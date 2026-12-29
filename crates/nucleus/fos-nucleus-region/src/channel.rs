//! `NUC.07 G1` (`fos-1a1ce`: `fos-s2ye`, `fos-wwtn`, `fos-qf1j`, `fos-hh7k`, `fos-bvo4`, `fos-v955`):
//! IPC channels, atomic payload + capability transfer, `SendPermit` reserve-then-commit,
//! one-decision-per-call `channel_call` / `ReplyToken` / `channel_reply_and_receive`,
//! same-CPU direct-switch with budget donation and SMT/core-tag checks (`§8.6`),
//! poll-scoped activations with `DetachedCancelled` tombstones (`§10.4`), nested adoption
//! cancellation fencing, and `DEC-53` shared ring channel upgrade validation.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline, and direct composition with
//! `fos-nucleus-object` (`Rights`, `ObjectKind`, `HandleValue`) and `crate::cx` (`LabelSet`,
//! `PrincipalRef`, `CxWire`).
#![forbid(unsafe_code)]

use crate::CancelKind;
use crate::cx::{LabelSet, MAX_CHAIN_DEPTH, PrincipalRef};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{HandleValue, ObjectKind, RegionId, Rights, SlotGeneration};

pub const DEFAULT_MAX_QUEUE_MSGS: usize = 16;
pub const DEFAULT_MAX_MSG_BYTES: usize = 4096;
pub const DEFAULT_MAX_MSG_HANDLES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointSide {
    A,
    B,
}

impl EndpointSide {
    pub const fn peer(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointRef {
    pub channel: ChannelId,
    pub side: EndpointSide,
    pub generation: u64,
}

/// A place in the peer's queue, kept for one message. The record of a used one serves again with
/// the next generation, so an old id never stands for a later permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SendPermitId {
    slot: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CallId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReplyToken {
    pub call_id: CallId,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActivationId {
    pub index: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThreadId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortKey(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiveScope {
    Endpoint(EndpointRef),
    Port(PortKey),
    /// Bare `port_wait` observes readiness ONLY; §8.6 forbids direct switch/adoption into it.
    BarePortWait(PortKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    OutOfMemory,
    InvalidEndpoint,
    StaleEndpoint,
    PeerClosed,
    ServerPanicked,
    QueueFull,
    PayloadTooLarge,
    TooManyHandles,
    LabelFlowDenied,
    InvalidPermit,
    PermitAlreadyUsed,
    InvalidHandle,
    StaleHandle,
    DuplicateHandleInMessage,
    HandleNotTransferable,
    CapabilityWideningDenied,
    OneWayCannotAdopt,
    InvalidCall,
    StaleToken,
    ReplyTokenNotOwned,
    InvalidThread,
    ThreadNotWaiting,
    BudgetExhausted,
    DelegationDepthExceeded,
    NoSealedDispatcher,
    ConcurrentActivationEntry,
    SuspensionInCriticalSection,
    ActivationFenced,
    InvalidActivation,
    DetachedCancelledOnlyReleaseAllowed,
    FinishRequiresTerminalOrHandoff,
    ManifestPeerDenied,
    UpgradeParameterMismatch,
    ExplicitMultiLevelNotAdmitted,
    SharedRingNonTransferable,
    InvariantViolation(&'static str),
}

/// Reason direct switch was declined in favor of normal queued dispatch (`§8.6`, `fos-qf1j`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectSwitchDecline {
    ServerNotWaiting,
    ReceiveScopeMismatch,
    BarePortWaitOnly,
    MissingAdoptOnReceiveProfile,
    DifferentCpu,
    AffinityDisallowed,
    IncompatibleSecurityTag,
    IncompatibleSmtSiblingTag,
    TeamOrLeaseMismatch,
    DelegationDepthExceeded,
    InsufficientCallerBudget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchPath {
    DirectSwitch {
        caller: ThreadId,
        server: ThreadId,
        cpu: u32,
        activation: ActivationId,
    },
    QueuedFallback {
        caller: ThreadId,
        reason: DirectSwitchDecline,
    },
}

/// Fixed-capacity inline byte buffer (no heap churn per message, `#![no_std]` clean).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgPayload {
    pub bytes: FallibleVec<u8>,
}

impl MsgPayload {
    pub fn try_from_slice(data: &[u8], budget: &mut AllocBudget) -> Result<Self, ChannelError> {
        let mut bytes = FallibleVec::try_with_capacity(data.len(), budget)
            .map_err(|_| ChannelError::OutOfMemory)?;
        for &b in data {
            bytes
                .try_push(b, budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
        }
        Ok(Self { bytes })
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Transferable handle transfer specification (sender handle + attenuated rights).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleTransferItem {
    pub handle: HandleValue,
    pub requested_rights: Rights,
}

/// Kernel capability entry stored in a thread/process handle table (`fos-s2ye`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapSlot {
    pub generation: u64,
    pub occupied: bool,
    pub object_id: u64,
    pub object_gen: u64,
    pub kind: ObjectKind,
    pub rights: Rights,
    pub origin_rights: Rights,
    pub label: LabelSet,
    pub non_transferable_override: bool,
}

/// In-flight transferred handle sitting inside a queued message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightHandle {
    pub object_id: u64,
    pub object_gen: u64,
    pub kind: ObjectKind,
    pub rights: Rights,
    pub origin_rights: Rights,
    pub label: LabelSet,
}

/// Minimal authenticated wire metadata attached to every message (never confers authority).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgWireMeta {
    pub sender_principal: PrincipalRef,
    pub sender_region: RegionId,
    pub sender_label: LabelSet,
    pub seq: u64,
}

/// One queued or delivered channel message.
#[derive(Clone, Debug)]
pub struct ChannelMessage {
    pub meta: MsgWireMeta,
    pub payload: MsgPayload,
    pub handles: FallibleVec<InFlightHandle>,
    pub call_id: Option<CallId>,
    pub reply_token: Option<ReplyToken>,
}

/// Result returned to a receiver from `channel_receive` or `channel_reply_and_receive`.
#[derive(Clone, Debug)]
pub struct ReceivedMessage {
    pub meta: MsgWireMeta,
    pub payload: MsgPayload,
    pub handles: FallibleVec<HandleValue>,
    pub call_id: Option<CallId>,
    pub reply_token: Option<ReplyToken>,
    pub direct_activation: Option<ActivationId>,
}

/// Sealed dispatcher profile required before `ADOPT_ON_RECEIVE` (`§10.4`, `§8.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedDispatcherProfile {
    pub adopt_on_receive: bool,
    pub recovery_unit_id: u64,
    pub supervisor_continuation: u64,
    pub reserved_grace_cpu: u64,
    pub supervisory_grace_window: u64,
}

/// Server receive-wait registration (`§8.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitingReceive {
    pub scope: ReceiveScope,
    pub slot_gen: u64,
    pub slot_handed_off: bool,
}

/// Thread / worker execution & isolation attributes (`§8.6`, `fos-qf1j`, `fos-hh7k`).
#[derive(Clone, Debug)]
pub struct ThreadConfig {
    pub principal: PrincipalRef,
    pub home_region: RegionId,
    pub cpu_id: u32,
    pub affinity_mask: u64,
    pub security_tag: u64,
    pub smt_sibling_tag: Option<u64>,
    pub team_id: u64,
    pub lease_epoch: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub label: LabelSet,
    pub dispatcher: Option<SealedDispatcherProfile>,
}

#[derive(Clone, Debug)]
struct ThreadRecord {
    principal: PrincipalRef,
    home_region: RegionId,
    cpu_id: u32,
    last_cpu: u32,
    affinity_mask: u64,
    security_tag: u64,
    smt_sibling_tag: Option<u64>,
    team_id: u64,
    lease_epoch: u64,
    base_priority: u8,
    effective_priority: u8,
    budget_cost: u64,
    budget_cpu: u64,
    label: LabelSet,
    dispatcher: Option<SealedDispatcherProfile>,
    waiting: Option<WaitingReceive>,
    handles: FallibleVec<CapSlot>,
    active_stack: FallibleVec<ActivationId>,
    private_release_keys: FallibleVec<u64>,
    quarantined_restarts: u64,
    slot_gen_counter: u64,
}

/// Terminal outcome of a kernel-mediated call (`§10.4`, `FOS-INV-28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTerminal {
    Replied {
        payload: MsgPayload,
        handles: FallibleVec<HandleValue>,
    },
    PeerClosed,
    ServerPanicked,
    TimedOut,
    Cancelled(CancelKind),
}

#[derive(Clone, Debug)]
struct CallRecord {
    caller: ThreadId,
    caller_region: RegionId,
    client_ep: EndpointRef,
    server_ep: EndpointRef,
    deadline: u64,
    depth: u8,
    parent_activation: Option<ActivationId>,
    reply_holder: Option<ThreadId>,
    reply_token_gen: u64,
    reply_token_retired: bool,
    ack_settled: bool,
    decision_count: u32,
    terminal: Option<CallTerminal>,
    adopted_activation: Option<ActivationId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationPhase {
    Active {
        poll_cookie: u64,
        in_critical_section: bool,
    },
    Suspended {
        continuation_id: u64,
    },
    DetachedCancelled {
        grace_remaining: u64,
        supervisory_deadline: u64,
        fenced_continuation: u64,
        recovery_unit_id: u64,
    },
    Finished,
    Quarantined,
}

#[derive(Clone, Debug)]
struct ActivationRecord {
    generation: u64,
    call_id: CallId,
    server_thread: ThreadId,
    donor_thread: ThreadId,
    donor_region: RegionId,
    parent_activation: Option<ActivationId>,
    donated_priority: u8,
    depth: u8,
    phase: ActivationPhase,
    counted_as_guest: bool,
    detached_once: bool,
    private_release_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointPhase {
    Open,
    Closed,
    RegionFaulted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedRingMode {
    Ordinary,
    ExplicitMultiLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedRingUpgradeRequest {
    pub schema_hash: u64,
    pub max_messages: u32,
    pub max_bytes: u32,
    pub pairing_nonce: u64,
    pub mode: SharedRingMode,
    pub peer_named_in_manifest: bool,
    pub admitted_explicit_multi_level: bool,
}

#[derive(Clone, Debug)]
struct EndpointState {
    generation: u64,
    owner: ThreadId,
    region: RegionId,
    label: LabelSet,
    phase: EndpointPhase,
    bound_port: Option<PortKey>,
    queue: FallibleVec<ChannelMessage>,
    reserved_permits: usize,
    next_send_seq: u64,
    next_recv_seq: u64,
    shared_ring_pending: Option<SharedRingUpgradeRequest>,
    shared_ring_active: bool,
}

#[derive(Clone, Debug)]
struct ChannelRecord {
    max_messages: usize,
    max_bytes: usize,
    max_handles: usize,
    ep_a: EndpointState,
    ep_b: EndpointState,
}

impl ChannelRecord {
    /// The generation in which another channel can have this record: nobody can use either end any
    /// more. A record at its last generation stays unused.
    fn next_generation(&self) -> Option<u64> {
        let ends = [&self.ep_a, &self.ep_b];
        if ends.iter().any(|end| end.phase == EndpointPhase::Open) {
            return None;
        }
        self.ep_a.generation.checked_add(1)
    }
}

#[derive(Clone, Copy, Debug)]
struct SendPreconditions {
    sender_tid: ThreadId,
    sender_region: RegionId,
    sender_label: LabelSet,
    sender_principal: PrincipalRef,
    max_handles: usize,
    peer_ref: EndpointRef,
}

#[derive(Clone, Copy, Debug)]
struct SendPermitRecord {
    sender_ep: EndpointRef,
    generation: u64,
    used: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeakRecord {
    pub call_id: CallId,
    pub holder: ThreadId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChargeRecord {
    pub actor: ThreadId,
    pub payer: ThreadId,
    pub payer_region: RegionId,
    pub call_id: Option<CallId>,
    pub cost: u64,
    pub cpu: u64,
}

/// Summary of `PL-ipc` direct-switch loop probe (`fos-1a1ce`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlIpcReport {
    pub calls_completed: u64,
    pub direct_switches: u64,
    pub queued_fallbacks: u64,
    pub direct_switch_pct: u64,
}

/// `NUC.07 G1` kernel IPC channel, call, direct-switch, activation, and shared-ring runtime.
pub struct IpcRuntime {
    now_ns: u64,
    live_lease_epoch: u64,
    next_object_id: u64,
    next_poll_cookie: u64,
    threads: FallibleVec<ThreadRecord>,
    channels: FallibleVec<ChannelRecord>,
    permits: FallibleVec<SendPermitRecord>,
    calls: FallibleVec<CallRecord>,
    activations: FallibleVec<ActivationRecord>,
    region_guests: FallibleVec<u32>,
    dispatch_trace: FallibleVec<DispatchPath>,
    dispatch_trace_dropped: u64,
    charges: FallibleVec<ChargeRecord>,
    leaks: FallibleVec<LeakRecord>,
    total_cost_charged: u64,
    total_cpu_charged: u64,
}

impl IpcRuntime {
    pub fn new(live_lease_epoch: u64) -> Self {
        Self {
            now_ns: 0,
            live_lease_epoch,
            next_object_id: 1,
            next_poll_cookie: 1,
            threads: FallibleVec::new(),
            channels: FallibleVec::new(),
            permits: FallibleVec::new(),
            calls: FallibleVec::new(),
            activations: FallibleVec::new(),
            region_guests: FallibleVec::new(),
            dispatch_trace: FallibleVec::new(),
            dispatch_trace_dropped: 0,
            charges: FallibleVec::new(),
            leaks: FallibleVec::new(),
            total_cost_charged: 0,
            total_cpu_charged: 0,
        }
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    pub fn dispatch_trace(&self) -> &[DispatchPath] {
        self.dispatch_trace.as_slice()
    }

    /// Count of post-commit IPC dispatch trace entries dropped under OOM (`fos-gmu0o.19`).
    pub const fn dispatch_trace_dropped(&self) -> u64 {
        self.dispatch_trace_dropped
    }

    pub fn charges(&self) -> &[ChargeRecord] {
        self.charges.as_slice()
    }

    pub fn leaks(&self) -> &[LeakRecord] {
        self.leaks.as_slice()
    }

    pub fn region_guest_count(&self, region: RegionId) -> u32 {
        self.region_guests
            .as_slice()
            .get(region)
            .copied()
            .unwrap_or(0)
    }

    pub fn thread_budget(&self, tid: ThreadId) -> Result<(u64, u64), ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        Ok((t.budget_cost, t.budget_cpu))
    }

    pub fn thread_priority(&self, tid: ThreadId) -> Result<u8, ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        Ok(t.effective_priority)
    }

    pub fn thread_quarantined_restarts(&self, tid: ThreadId) -> Result<u64, ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        Ok(t.quarantined_restarts)
    }

    pub fn call_terminal(&self, call_id: CallId) -> Result<Option<&CallTerminal>, ChannelError> {
        let c = self
            .calls
            .as_slice()
            .get(call_id.0)
            .ok_or(ChannelError::InvalidCall)?;
        Ok(c.terminal.as_ref())
    }

    pub fn call_decision_count(&self, call_id: CallId) -> Result<u32, ChannelError> {
        let c = self
            .calls
            .as_slice()
            .get(call_id.0)
            .ok_or(ChannelError::InvalidCall)?;
        Ok(c.decision_count)
    }

    pub fn activation_phase(&self, act: ActivationId) -> Result<ActivationPhase, ChannelError> {
        let rec = self
            .activations
            .as_slice()
            .get(act.index)
            .ok_or(ChannelError::InvalidActivation)?;
        if rec.generation != act.generation {
            return Err(ChannelError::ActivationFenced);
        }
        Ok(rec.phase)
    }

    /// Return the current stack-top activation or tombstone ID for `tid` (carries live generation!).
    pub fn current_activation(&self, tid: ThreadId) -> Result<Option<ActivationId>, ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        Ok(t.active_stack.as_slice().last().copied())
    }

    fn ensure_region_slot(
        &mut self,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), ChannelError> {
        while self.region_guests.len() <= region {
            self.region_guests
                .try_push(0, budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
        }
        Ok(())
    }

    pub fn spawn_thread(
        &mut self,
        cfg: ThreadConfig,
        budget: &mut AllocBudget,
    ) -> Result<ThreadId, ChannelError> {
        self.ensure_region_slot(cfg.home_region, budget)?;
        let id = ThreadId(self.threads.len());
        self.threads
            .try_push(
                ThreadRecord {
                    principal: cfg.principal,
                    home_region: cfg.home_region,
                    cpu_id: cfg.cpu_id,
                    last_cpu: cfg.cpu_id,
                    affinity_mask: cfg.affinity_mask,
                    security_tag: cfg.security_tag,
                    smt_sibling_tag: cfg.smt_sibling_tag,
                    team_id: cfg.team_id,
                    lease_epoch: cfg.lease_epoch,
                    base_priority: cfg.priority,
                    effective_priority: cfg.priority,
                    budget_cost: cfg.budget_cost,
                    budget_cpu: cfg.budget_cpu,
                    label: cfg.label,
                    dispatcher: cfg.dispatcher,
                    waiting: None,
                    handles: FallibleVec::new(),
                    active_stack: FallibleVec::new(),
                    private_release_keys: FallibleVec::new(),
                    quarantined_restarts: 0,
                    slot_gen_counter: 1,
                },
                budget,
            )
            .map_err(|_| ChannelError::OutOfMemory)?;
        Ok(id)
    }

    pub fn register_private_release_key(
        &mut self,
        tid: ThreadId,
        key: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), ChannelError> {
        let t = self
            .threads
            .get_mut(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        t.private_release_keys
            .try_push(key, budget)
            .map_err(|_| ChannelError::OutOfMemory)
    }

    pub fn insert_handle(
        &mut self,
        owner: ThreadId,
        kind: ObjectKind,
        rights: Rights,
        label: LabelSet,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ChannelError> {
        let object_id = self.next_object_id;
        self.next_object_id += 1;
        let t = self
            .threads
            .get_mut(owner.0)
            .ok_or(ChannelError::InvalidThread)?;
        // Reuse vacant slot with bumped generation if available.
        let vacant = t.handles.as_slice().iter().position(|s| !s.occupied);
        if let Some(idx) = vacant {
            let slot = t.handles.get_mut(idx).ok_or(ChannelError::InvalidHandle)?;
            slot.generation += 1;
            slot.occupied = true;
            slot.object_id = object_id;
            slot.object_gen = 1;
            slot.kind = kind;
            slot.rights = rights;
            slot.origin_rights = rights;
            slot.label = label;
            slot.non_transferable_override = false;
            return Ok(HandleValue::new(idx, slot.generation));
        }
        let idx = t.handles.len();
        t.handles
            .try_push(
                CapSlot {
                    generation: 1,
                    occupied: true,
                    object_id,
                    object_gen: 1,
                    kind,
                    rights,
                    origin_rights: rights,
                    label,
                    non_transferable_override: false,
                },
                budget,
            )
            .map_err(|_| ChannelError::OutOfMemory)?;
        Ok(HandleValue::new(idx, 1))
    }

    pub fn inspect_handle(&self, owner: ThreadId, h: HandleValue) -> Result<CapSlot, ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(owner.0)
            .ok_or(ChannelError::InvalidThread)?;
        let slot = t
            .handles
            .as_slice()
            .get(h.slot)
            .ok_or(ChannelError::InvalidHandle)?;
        if !slot.occupied || slot.generation != h.generation.0 {
            return Err(ChannelError::StaleHandle);
        }
        Ok(*slot)
    }

    /// A channel between two threads. It takes the record of one with both ends closed, in the next
    /// generation, so a reference to an end of that one is stale from here on.
    pub fn create_channel(
        &mut self,
        owner_a: ThreadId,
        owner_b: ThreadId,
        max_messages: usize,
        max_bytes: usize,
        max_handles: usize,
        budget: &mut AllocBudget,
    ) -> Result<(EndpointRef, EndpointRef), ChannelError> {
        let (reg_a, lbl_a) = {
            let ta = self
                .threads
                .as_slice()
                .get(owner_a.0)
                .ok_or(ChannelError::InvalidThread)?;
            (ta.home_region, ta.label)
        };
        let (reg_b, lbl_b) = {
            let tb = self
                .threads
                .as_slice()
                .get(owner_b.0)
                .ok_or(ChannelError::InvalidThread)?;
            (tb.home_region, tb.label)
        };
        let mut records = self.channels.as_slice().iter().enumerate();
        let free = records.find_map(|(i, record)| Some((i, record.next_generation()?)));
        let (index, generation) = free.unwrap_or((self.channels.len(), 1));
        let end = |owner, region, label| EndpointState {
            generation,
            owner,
            region,
            label,
            phase: EndpointPhase::Open,
            bound_port: None,
            queue: FallibleVec::new(),
            reserved_permits: 0,
            next_send_seq: 1,
            next_recv_seq: 1,
            shared_ring_pending: None,
            shared_ring_active: false,
        };
        let record = ChannelRecord {
            max_messages: max_messages.max(1),
            max_bytes,
            max_handles,
            ep_a: end(owner_a, reg_a, lbl_a),
            ep_b: end(owner_b, reg_b, lbl_b),
        };
        match self.channels.get_mut(index) {
            Some(place) => *place = record,
            None => self
                .channels
                .try_push(record, budget)
                .map_err(|_| ChannelError::OutOfMemory)?,
        }
        let end = |side| EndpointRef {
            channel: ChannelId(index),
            side,
            generation,
        };
        Ok((end(EndpointSide::A), end(EndpointSide::B)))
    }

    pub fn bind_endpoint_to_port(
        &mut self,
        ep: EndpointRef,
        port: PortKey,
    ) -> Result<(), ChannelError> {
        let st = self.endpoint_mut(ep)?;
        st.bound_port = Some(port);
        Ok(())
    }

    /// Register a server thread as blocked waiting in `channel_receive`, `channel_reply_and_receive`,
    /// or bare `port_wait` (`§8.6`).
    pub fn park_receive(
        &mut self,
        server: ThreadId,
        scope: ReceiveScope,
    ) -> Result<(), ChannelError> {
        let t = self
            .threads
            .get_mut(server.0)
            .ok_or(ChannelError::InvalidThread)?;
        t.slot_gen_counter += 1;
        let sg = t.slot_gen_counter;
        t.waiting = Some(WaitingReceive {
            scope,
            slot_gen: sg,
            slot_handed_off: false,
        });
        Ok(())
    }

    fn endpoint(&self, ep: EndpointRef) -> Result<&EndpointState, ChannelError> {
        let ch = self
            .channels
            .as_slice()
            .get(ep.channel.0)
            .ok_or(ChannelError::InvalidEndpoint)?;
        let st = match ep.side {
            EndpointSide::A => &ch.ep_a,
            EndpointSide::B => &ch.ep_b,
        };
        if st.generation != ep.generation {
            return Err(ChannelError::StaleEndpoint);
        }
        Ok(st)
    }

    fn endpoint_mut(&mut self, ep: EndpointRef) -> Result<&mut EndpointState, ChannelError> {
        let ch = self
            .channels
            .get_mut(ep.channel.0)
            .ok_or(ChannelError::InvalidEndpoint)?;
        let st = match ep.side {
            EndpointSide::A => &mut ch.ep_a,
            EndpointSide::B => &mut ch.ep_b,
        };
        if st.generation != ep.generation {
            return Err(ChannelError::StaleEndpoint);
        }
        Ok(st)
    }

    fn peer_endpoint_ref(&self, ep: EndpointRef) -> Result<EndpointRef, ChannelError> {
        let ch = self
            .channels
            .as_slice()
            .get(ep.channel.0)
            .ok_or(ChannelError::InvalidEndpoint)?;
        let peer_side = ep.side.peer();
        let peer_st = match peer_side {
            EndpointSide::A => &ch.ep_a,
            EndpointSide::B => &ch.ep_b,
        };
        Ok(EndpointRef {
            channel: ep.channel,
            side: peer_side,
            generation: peer_st.generation,
        })
    }

    /// §10.4 reserve-then-commit `SendPermit`. The queue has the memory for the message from here
    /// on, so [`Self::channel_send_payload`] with the permit needs none.
    pub fn reserve_send_permit(
        &mut self,
        sender_ep: EndpointRef,
        budget: &mut AllocBudget,
    ) -> Result<SendPermitId, ChannelError> {
        let sender_owner = self.endpoint(sender_ep)?.owner;
        self.ensure_not_fenced_tombstone(sender_owner)?;
        let peer_ref = {
            let ch = self
                .channels
                .as_slice()
                .get(sender_ep.channel.0)
                .ok_or(ChannelError::InvalidEndpoint)?;
            let my = self.endpoint(sender_ep)?;
            if my.phase != EndpointPhase::Open {
                return Err(ChannelError::PeerClosed);
            }
            let pr = self.peer_endpoint_ref(sender_ep)?;
            let peer = self.endpoint(pr)?;
            match peer.phase {
                EndpointPhase::Open => {}
                EndpointPhase::Closed => return Err(ChannelError::PeerClosed),
                EndpointPhase::RegionFaulted => return Err(ChannelError::ServerPanicked),
            }
            if !peer.label.dominates(my.label) {
                return Err(ChannelError::LabelFlowDenied);
            }
            if peer.queue.len() + peer.reserved_permits >= ch.max_messages {
                return Err(ChannelError::QueueFull);
            }
            pr
        };
        let peer_mut = self.endpoint_mut(peer_ref)?;
        peer_mut
            .queue
            .try_reserve(peer_mut.reserved_permits + 1, budget)
            .map_err(|_| ChannelError::OutOfMemory)?;
        let mut records = self.permits.as_slice().iter();
        let slot = match records.position(|record| record.used) {
            Some(slot) => slot,
            None => {
                let unused = SendPermitRecord {
                    sender_ep,
                    generation: 0,
                    used: true,
                };
                self.permits
                    .try_push(unused, budget)
                    .map_err(|_| ChannelError::OutOfMemory)?;
                self.permits.len() - 1
            }
        };
        let record = self
            .permits
            .get_mut(slot)
            .ok_or(ChannelError::InvalidPermit)?;
        let generation = record.generation + 1;
        *record = SendPermitRecord {
            sender_ep,
            generation,
            used: false,
        };
        self.endpoint_mut(peer_ref)?.reserved_permits += 1;
        Ok(SendPermitId { slot, generation })
    }

    /// The record of a permit that nobody has used or given back.
    fn live_permit(&self, permit: SendPermitId) -> Result<&SendPermitRecord, ChannelError> {
        let record = self
            .permits
            .get(permit.slot)
            .ok_or(ChannelError::InvalidPermit)?;
        if record.used || record.generation != permit.generation {
            return Err(ChannelError::PermitAlreadyUsed);
        }
        Ok(record)
    }

    /// How many records of channels there are, with those that wait for another channel, and how
    /// many messages are in them.
    pub fn channel_census(&self) -> (usize, usize) {
        let records = self.channels.as_slice();
        let waiting = records
            .iter()
            .map(|record| record.ep_a.queue.len() + record.ep_b.queue.len());
        (records.len(), waiting.sum())
    }

    /// Give the place back, or take it for the message that is being sent. The channel may have
    /// ended meanwhile, and its places with it.
    pub fn abort_send_permit(&mut self, permit: SendPermitId) -> Result<(), ChannelError> {
        let ep = self.live_permit(permit)?.sender_ep;
        if let Some(record) = self.permits.get_mut(permit.slot) {
            record.used = true;
        }
        if self.endpoint(ep).is_err() {
            return Ok(());
        }
        let peer_ref = self.peer_endpoint_ref(ep)?;
        let peer = self.endpoint_mut(peer_ref)?;
        peer.reserved_permits = peer.reserved_permits.saturating_sub(1);
        Ok(())
    }

    /// `fos-s2ye`: Validate ALL handles and payload BEFORE mutating a single handle-table slot!
    fn prepare_atomic_handles(
        &self,
        sender: ThreadId,
        peer_label: LabelSet,
        max_handles: usize,
        items: &[HandleTransferItem],
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<InFlightHandle>, ChannelError> {
        if items.len() > max_handles {
            return Err(ChannelError::TooManyHandles);
        }
        let sender_rec = self
            .threads
            .as_slice()
            .get(sender.0)
            .ok_or(ChannelError::InvalidThread)?;

        // Check duplicate handle slots in the same message (no duplication!).
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                if items[i].handle.slot == items[j].handle.slot {
                    return Err(ChannelError::DuplicateHandleInMessage);
                }
            }
        }

        let mut prepared = FallibleVec::try_with_capacity(items.len(), budget)
            .map_err(|_| ChannelError::OutOfMemory)?;
        for item in items {
            let slot = sender_rec
                .handles
                .as_slice()
                .get(item.handle.slot)
                .ok_or(ChannelError::InvalidHandle)?;
            if !slot.occupied || slot.generation != item.handle.generation.0 {
                return Err(ChannelError::StaleHandle);
            }
            if slot.non_transferable_override
                || !slot.kind.allows_transfer()
                || !slot.rights.contains(Rights::TRANSFER)
            {
                return Err(ChannelError::HandleNotTransferable);
            }
            if !item.requested_rights.is_subset_of(slot.rights) {
                return Err(ChannelError::CapabilityWideningDenied);
            }
            if !peer_label.dominates(slot.label) {
                return Err(ChannelError::LabelFlowDenied);
            }
            prepared
                .try_push(
                    InFlightHandle {
                        object_id: slot.object_id,
                        object_gen: slot.object_gen,
                        kind: slot.kind,
                        rights: item.requested_rights,
                        origin_rights: slot.origin_rights,
                        label: slot.label,
                    },
                    budget,
                )
                .map_err(|_| ChannelError::OutOfMemory)?;
        }
        Ok(prepared)
    }

    /// Commit removal of already-validated handles from sender's table (bumping slot generation).
    fn commit_remove_handles(&mut self, sender: ThreadId, items: &[HandleTransferItem]) {
        if let Some(t) = self.threads.get_mut(sender.0) {
            for item in items {
                if let Some(slot) = t.handles.get_mut(item.handle.slot) {
                    slot.occupied = false;
                    slot.generation += 1;
                }
            }
        }
    }

    /// Install in-flight handles into receiver's handle table (all-or-nothing pre-allocated).
    fn install_handles(
        &mut self,
        receiver: ThreadId,
        in_flight: &[InFlightHandle],
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<HandleValue>, ChannelError> {
        let mut out: FallibleVec<HandleValue> =
            FallibleVec::try_with_capacity(in_flight.len(), budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
        let t = self
            .threads
            .get_mut(receiver.0)
            .ok_or(ChannelError::InvalidThread)?;
        for (installed, h) in in_flight.iter().enumerate() {
            let vacant = t.handles.as_slice().iter().position(|s| !s.occupied);
            let hv = if let Some(idx) = vacant {
                let slot = t.handles.get_mut(idx).ok_or(ChannelError::InvalidHandle)?;
                slot.generation += 1;
                slot.occupied = true;
                slot.object_id = h.object_id;
                slot.object_gen = h.object_gen;
                slot.kind = h.kind;
                slot.rights = h.rights;
                slot.origin_rights = h.origin_rights;
                slot.label = h.label;
                slot.non_transferable_override = false;
                HandleValue::new(idx, slot.generation)
            } else {
                let idx = t.handles.len();
                if t.handles
                    .try_push(
                        CapSlot {
                            generation: 1,
                            occupied: true,
                            object_id: h.object_id,
                            object_gen: h.object_gen,
                            kind: h.kind,
                            rights: h.rights,
                            origin_rights: h.origin_rights,
                            label: h.label,
                            non_transferable_override: false,
                        },
                        budget,
                    )
                    .is_err()
                {
                    // Roll back already installed handles on OOM!
                    for k in 0..installed {
                        if let Some(prev) = out.get(k)
                            && let Some(slot) = t.handles.get_mut(prev.slot)
                        {
                            slot.occupied = false;
                            slot.generation += 1;
                        }
                    }
                    return Err(ChannelError::OutOfMemory);
                }
                HandleValue::new(idx, 1)
            };
            out.try_push(hv, budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
        }
        Ok(out)
    }

    /// Deny active work when caller thread has ANY `DetachedCancelled` / `Quarantined` / stale
    /// tombstone frame on its active stack (`fos-hh7k`).
    fn ensure_not_fenced_tombstone(&self, tid: ThreadId) -> Result<(), ChannelError> {
        let t = self
            .threads
            .as_slice()
            .get(tid.0)
            .ok_or(ChannelError::InvalidThread)?;
        for &frame in t.active_stack.as_slice().iter().rev() {
            let act = self
                .activations
                .as_slice()
                .get(frame.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.generation != frame.generation {
                return Err(ChannelError::ActivationFenced);
            }
            if matches!(
                act.phase,
                ActivationPhase::DetachedCancelled { .. } | ActivationPhase::Quarantined
            ) {
                return Err(ChannelError::DetachedCancelledOnlyReleaseAllowed);
            }
        }
        Ok(())
    }

    /// One-way send (`fos-s2ye`): delivers payload + handles + `MsgWireMeta` atomically,
    /// NEVER carrying an adoptable delegation token!
    pub fn channel_send_one_way(
        &mut self,
        permit: Option<SendPermitId>,
        sender_ep: EndpointRef,
        payload: &[u8],
        handles: &[HandleTransferItem],
        budget: &mut AllocBudget,
    ) -> Result<u64, ChannelError> {
        // What cannot be sent is refused before it is copied.
        self.validate_send_preconditions(permit, sender_ep, payload.len())?;
        let payload = MsgPayload::try_from_slice(payload, budget)?;
        self.channel_send_payload(permit, sender_ep, payload, handles, budget)
    }

    /// [`Self::channel_send_one_way`] for bytes that are in the message's own memory already. With
    /// a permit and without handles this allocates nothing.
    pub fn channel_send_payload(
        &mut self,
        permit: Option<SendPermitId>,
        sender_ep: EndpointRef,
        payload: MsgPayload,
        handles: &[HandleTransferItem],
        budget: &mut AllocBudget,
    ) -> Result<u64, ChannelError> {
        let len = payload.as_slice().len();
        let pre = self.validate_send_preconditions(permit, sender_ep, len)?;
        self.ensure_not_fenced_tombstone(pre.sender_tid)?;

        // Phase 1: Validate ALL handles & allocate buffers BEFORE mutating any state!
        let peer_label = self.endpoint(pre.peer_ref)?.label;
        let prepared_handles = self.prepare_atomic_handles(
            pre.sender_tid,
            peer_label,
            pre.max_handles,
            handles,
            budget,
        )?;

        // Phase 2: Atomic commit! Push onto queue BEFORE mutating permit/seq/sender handles so OOM rolls back cleanly.
        let seq = self.endpoint(sender_ep)?.next_send_seq;
        let msg = ChannelMessage {
            meta: MsgWireMeta {
                sender_principal: pre.sender_principal,
                sender_region: pre.sender_region,
                sender_label: pre.sender_label,
                seq,
            },
            payload,
            handles: prepared_handles,
            call_id: None,
            reply_token: None,
        };
        let peer = self.endpoint_mut(pre.peer_ref)?;
        // The memory of those who have a permit stays theirs.
        let places = peer.reserved_permits + usize::from(permit.is_none());
        peer.queue
            .try_reserve(places, budget)
            .and_then(|()| peer.queue.try_push(msg, budget))
            .map_err(|_| ChannelError::OutOfMemory)?;
        if let Some(permit) = permit {
            self.abort_send_permit(permit)?;
        }
        self.endpoint_mut(sender_ep)?.next_send_seq += 1;
        self.commit_remove_handles(pre.sender_tid, handles);
        Ok(seq)
    }

    fn validate_send_preconditions(
        &self,
        permit: Option<SendPermitId>,
        sender_ep: EndpointRef,
        payload_len: usize,
    ) -> Result<SendPreconditions, ChannelError> {
        if let Some(permit) = permit
            && self.live_permit(permit)?.sender_ep != sender_ep
        {
            return Err(ChannelError::PermitAlreadyUsed);
        }
        let ch = self
            .channels
            .as_slice()
            .get(sender_ep.channel.0)
            .ok_or(ChannelError::InvalidEndpoint)?;
        if payload_len > ch.max_bytes {
            return Err(ChannelError::PayloadTooLarge);
        }
        let my = self.endpoint(sender_ep)?;
        if my.phase != EndpointPhase::Open {
            return Err(ChannelError::PeerClosed);
        }
        let peer_ref = self.peer_endpoint_ref(sender_ep)?;
        let peer = self.endpoint(peer_ref)?;
        match peer.phase {
            EndpointPhase::Open => {}
            EndpointPhase::Closed => return Err(ChannelError::PeerClosed),
            EndpointPhase::RegionFaulted => return Err(ChannelError::ServerPanicked),
        }
        if !peer.label.dominates(my.label) {
            return Err(ChannelError::LabelFlowDenied);
        }
        if permit.is_none() && peer.queue.len() + peer.reserved_permits >= ch.max_messages {
            return Err(ChannelError::QueueFull);
        }
        let sender_thread = self
            .threads
            .as_slice()
            .get(my.owner.0)
            .ok_or(ChannelError::InvalidThread)?;
        Ok(SendPreconditions {
            sender_tid: my.owner,
            sender_region: my.region,
            sender_label: my.label,
            sender_principal: sender_thread.principal,
            max_handles: ch.max_handles,
            peer_ref,
        })
    }

    /// §10.4: Attempting to adopt a one-way message is always refused!
    pub fn adopt_received_message(
        &mut self,
        server: ThreadId,
        msg: &ReceivedMessage,
        budget: &mut AllocBudget,
    ) -> Result<ActivationId, ChannelError> {
        let Some(call_id) = msg.call_id else {
            return Err(ChannelError::OneWayCannotAdopt);
        };
        if let Some(existing) = msg.direct_activation {
            self.ensure_not_fenced_tombstone(server)?;
            let c = self
                .calls
                .as_slice()
                .get(call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if c.terminal.is_some() {
                return Err(ChannelError::StaleToken);
            }
            if c.adopted_activation != Some(existing) {
                return Err(ChannelError::ActivationFenced);
            }
            let act = self
                .activations
                .as_slice()
                .get(existing.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.generation != existing.generation || act.call_id != call_id {
                return Err(ChannelError::ActivationFenced);
            }
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            return Ok(existing);
        }
        self.install_adoption(server, call_id, true, budget)
    }

    /// Check §8.6 direct-switch eligibility without mutating state.
    fn check_direct_switch_eligibility(
        &self,
        caller_tid: ThreadId,
        server_tid: ThreadId,
        server_ep: EndpointRef,
        server_bound_port: Option<PortKey>,
        next_depth: u8,
    ) -> Result<u32, DirectSwitchDecline> {
        let caller = &self.threads.as_slice()[caller_tid.0];
        let server = &self.threads.as_slice()[server_tid.0];

        if usize::from(next_depth) >= MAX_CHAIN_DEPTH {
            return Err(DirectSwitchDecline::DelegationDepthExceeded);
        }
        if caller.budget_cpu == 0 && caller.budget_cost == 0 {
            return Err(DirectSwitchDecline::InsufficientCallerBudget);
        }
        let Some(wait) = server.waiting else {
            return Err(DirectSwitchDecline::ServerNotWaiting);
        };
        if wait.slot_handed_off {
            return Err(DirectSwitchDecline::ServerNotWaiting);
        }
        match wait.scope {
            ReceiveScope::BarePortWait(_) => return Err(DirectSwitchDecline::BarePortWaitOnly),
            ReceiveScope::Endpoint(ep) if ep == server_ep => {}
            ReceiveScope::Port(pk) if server_bound_port == Some(pk) => {}
            _ => return Err(DirectSwitchDecline::ReceiveScopeMismatch),
        }
        let Some(disp) = server.dispatcher else {
            return Err(DirectSwitchDecline::MissingAdoptOnReceiveProfile);
        };
        if !disp.adopt_on_receive {
            return Err(DirectSwitchDecline::MissingAdoptOnReceiveProfile);
        }
        if server.last_cpu != caller.cpu_id {
            return Err(DirectSwitchDecline::DifferentCpu);
        }
        let cpu_bit = 1u64.checked_shl(caller.cpu_id).unwrap_or(0);
        if (server.affinity_mask & cpu_bit) == 0 {
            return Err(DirectSwitchDecline::AffinityDisallowed);
        }
        // §8.6: "A donated timeslice cannot borrow a security tag."
        if caller.security_tag != server.security_tag {
            return Err(DirectSwitchDecline::IncompatibleSecurityTag);
        }
        if let Some(sib_tag) = server.smt_sibling_tag
            && sib_tag != server.security_tag
        {
            return Err(DirectSwitchDecline::IncompatibleSmtSiblingTag);
        }
        if caller.team_id != server.team_id
            || caller.lease_epoch != self.live_lease_epoch
            || server.lease_epoch != self.live_lease_epoch
        {
            return Err(DirectSwitchDecline::TeamOrLeaseMismatch);
        }
        Ok(caller.cpu_id)
    }

    /// `channel_call` (`§10.4`, `§8.6`): atomic send + call creation + optional same-CPU direct switch
    /// with budget & priority donation!
    #[allow(clippy::too_many_arguments)]
    pub fn channel_call(
        &mut self,
        caller_ep: EndpointRef,
        payload: &[u8],
        handles: &[HandleTransferItem],
        call_deadline: u64,
        budget: &mut AllocBudget,
    ) -> Result<(CallId, DispatchPath), ChannelError> {
        let pre = self.validate_send_preconditions(None, caller_ep, payload.len())?;
        let caller_tid = pre.sender_tid;
        let caller_region = pre.sender_region;
        let caller_label = pre.sender_label;
        let caller_principal = pre.sender_principal;
        let max_handles = pre.max_handles;
        let server_ep = pre.peer_ref;
        self.ensure_not_fenced_tombstone(caller_tid)?;

        // Determine nesting depth and enclosing activation (if caller is itself running adopted!).
        let (parent_act, depth) = {
            let ct = &self.threads.as_slice()[caller_tid.0];
            if let Some(&top) = ct.active_stack.as_slice().last() {
                let rec = self
                    .activations
                    .as_slice()
                    .get(top.index)
                    .ok_or(ChannelError::InvalidActivation)?;
                if rec.generation != top.generation {
                    return Err(ChannelError::ActivationFenced);
                }
                let next_d = rec.depth + 1;
                if usize::from(next_d) >= MAX_CHAIN_DEPTH {
                    return Err(ChannelError::DelegationDepthExceeded);
                }
                (Some(top), next_d)
            } else {
                (None, 0)
            }
        };

        // Phase 1: Validate ALL handles & buffers before mutating anything!
        let server_label = self.endpoint(server_ep)?.label;
        let prepared_handles = self.prepare_atomic_handles(
            caller_tid,
            server_label,
            max_handles,
            handles,
            budget,
        )?;
        let prepared_payload = MsgPayload::try_from_slice(payload, budget)?;

        let (server_tid, server_bound_port) = {
            let st = self.endpoint(server_ep)?;
            (st.owner, st.bound_port)
        };

        // Allocate CallRecord!
        let call_id = CallId(self.calls.len());
        let reply_token = ReplyToken {
            call_id,
            generation: 1,
        };
        let seq = self.endpoint(caller_ep)?.next_send_seq;
        let msg = ChannelMessage {
            meta: MsgWireMeta {
                sender_principal: caller_principal,
                sender_region: caller_region,
                sender_label: caller_label,
                seq,
            },
            payload: prepared_payload,
            handles: prepared_handles,
            call_id: Some(call_id),
            reply_token: Some(reply_token),
        };

        // Push message + call atomically; preserve reserved send permits and roll back if call table OOMs!
        let peer = self.endpoint_mut(server_ep)?;
        let places = peer.reserved_permits + 1;
        peer.queue
            .try_reserve(places, budget)
            .and_then(|()| peer.queue.try_push(msg, budget))
            .map_err(|_| ChannelError::OutOfMemory)?;
        if self
            .calls
            .try_push(
                CallRecord {
                    caller: caller_tid,
                    caller_region,
                    client_ep: caller_ep,
                    server_ep,
                    deadline: call_deadline,
                    depth,
                    parent_activation: parent_act,
                    reply_holder: Some(server_tid),
                    reply_token_gen: 1,
                    reply_token_retired: false,
                    ack_settled: false,
                    decision_count: 0,
                    terminal: None,
                    adopted_activation: None,
                },
                budget,
            )
            .is_err()
        {
            if let Ok(ep_mut) = self.endpoint_mut(server_ep) {
                let _ = ep_mut.queue.pop();
            }
            return Err(ChannelError::OutOfMemory);
        }
        self.endpoint_mut(caller_ep)?.next_send_seq += 1;
        self.commit_remove_handles(caller_tid, handles);

        // Evaluate §8.6 direct switch!
        // Note: message & call are committed above, so if direct-switch allocation fails on OOM
        // we preserve server's wait state and fall back cleanly to `QueuedFallback` (zero lost calls!).
        let dispatch = match self.check_direct_switch_eligibility(
            caller_tid,
            server_tid,
            server_ep,
            server_bound_port,
            depth,
        ) {
            Ok(cpu) => match self.install_adoption(server_tid, call_id, true, budget) {
                Ok(act) => {
                    // Hand off server's blocked slot EXACTLY ONCE now that activation is installed!
                    if let Some(st) = self.threads.get_mut(server_tid.0) {
                        if let Some(ref mut w) = st.waiting {
                            w.slot_handed_off = true;
                        }
                        st.waiting = None;
                        st.cpu_id = cpu;
                        st.last_cpu = cpu;
                    }
                    DispatchPath::DirectSwitch {
                        caller: caller_tid,
                        server: server_tid,
                        cpu,
                        activation: act,
                    }
                }
                Err(_) => DispatchPath::QueuedFallback {
                    caller: caller_tid,
                    reason: DirectSwitchDecline::InsufficientCallerBudget,
                },
            },
            Err(reason) => DispatchPath::QueuedFallback {
                caller: caller_tid,
                reason,
            },
        };
        // Post-commit lab trace push: call is already durably queued/dispatched, so record a drop
        // counter if the trace vector cannot grow under OOM instead of failing after commit.
        if self.dispatch_trace.try_push(dispatch, budget).is_err() {
            self.dispatch_trace_dropped = self.dispatch_trace_dropped.saturating_add(1);
        }
        Ok((call_id, dispatch))
    }

    /// The number and the bytes of the message that [`Self::channel_receive`] takes next. It
    /// stays where it is, so that a caller can refuse it first. If it has no handles of its own,
    /// taking it out after that allocates nothing and cannot fail. If no message waits, both
    /// answer `None` as long as the peer can still send one, and `PeerClosed` when it has closed.
    pub fn first_message(
        &self,
        receiver_ep: EndpointRef,
    ) -> Result<Option<(u64, &[u8])>, ChannelError> {
        let st = self.endpoint(receiver_ep)?;
        if st.phase != EndpointPhase::Open {
            return Err(ChannelError::PeerClosed);
        }
        self.ensure_not_fenced_tombstone(st.owner)?;
        let Some(first) = st.queue.get(0) else {
            let peer = self.endpoint(self.peer_endpoint_ref(receiver_ep)?)?;
            if peer.phase != EndpointPhase::Open {
                return Err(ChannelError::PeerClosed);
            }
            return Ok(None);
        };
        if first.meta.seq != st.next_recv_seq {
            return Err(ChannelError::InvariantViolation(
                "non-monotonic channel seq",
            ));
        }
        Ok(Some((first.meta.seq, first.payload.as_slice())))
    }

    /// Receive the next message on `receiver_ep`, installing transferred handles atomically.
    /// Installs handles BEFORE dequeuing or bumping `next_recv_seq` so OOM never drops a message!
    pub fn channel_receive(
        &mut self,
        receiver_ep: EndpointRef,
        budget: &mut AllocBudget,
    ) -> Result<Option<ReceivedMessage>, ChannelError> {
        let (owner_tid, expected_seq, first_handles_copy) = {
            if self.first_message(receiver_ep)?.is_none() {
                return Ok(None);
            }
            let st = self.endpoint(receiver_ep)?;
            let first = &st.queue.as_slice()[0];
            let mut copy = FallibleVec::try_with_capacity(first.handles.len(), budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
            for &h in first.handles.as_slice() {
                copy.try_push(h, budget)
                    .map_err(|_| ChannelError::OutOfMemory)?;
            }
            (st.owner, st.next_recv_seq, copy)
        };
        // Install handles FIRST: on OOM, queue[0] and `next_recv_seq` remain 100% intact!
        let handles = self.install_handles(owner_tid, first_handles_copy.as_slice(), budget)?;
        let msg = {
            let st = self.endpoint_mut(receiver_ep)?;
            let n = st.queue.len();
            for i in 1..n {
                if let Some((prev, cur)) = st.queue.get_pair_mut(i - 1, i) {
                    core::mem::swap(prev, cur);
                }
            }
            let first = st
                .queue
                .pop()
                .ok_or(ChannelError::InvariantViolation("empty channel queue"))?;
            debug_assert_eq!(first.meta.seq, expected_seq);
            st.next_recv_seq += 1;
            first
        };
        let direct_activation = msg
            .call_id
            .and_then(|cid| self.calls.as_slice().get(cid.0))
            .and_then(|c| c.adopted_activation);
        Ok(Some(ReceivedMessage {
            meta: msg.meta,
            payload: msg.payload,
            handles,
            call_id: msg.call_id,
            reply_token: msg.reply_token,
            direct_activation,
        }))
    }

    /// Install a revocable poll-scoped activation for `call_id` on `server_thread`.
    fn install_adoption(
        &mut self,
        server_thread: ThreadId,
        call_id: CallId,
        enter_immediately: bool,
        budget: &mut AllocBudget,
    ) -> Result<ActivationId, ChannelError> {
        self.ensure_not_fenced_tombstone(server_thread)?;
        let (donor_thread, donor_region, parent_act, depth, donated_prio) = {
            let c = self
                .calls
                .as_slice()
                .get(call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if c.terminal.is_some() {
                return Err(ChannelError::StaleToken);
            }
            if c.adopted_activation.is_some() {
                return Err(ChannelError::ConcurrentActivationEntry);
            }
            let server_ep = self.endpoint(c.server_ep)?;
            if server_ep.owner != server_thread {
                return Err(ChannelError::InvalidThread);
            }
            let ct = self
                .threads
                .as_slice()
                .get(c.caller.0)
                .ok_or(ChannelError::InvalidThread)?;
            (
                c.caller,
                c.caller_region,
                c.parent_activation,
                c.depth,
                ct.effective_priority,
            )
        };
        let server_disp = self
            .threads
            .as_slice()
            .get(server_thread.0)
            .ok_or(ChannelError::InvalidThread)?
            .dispatcher
            .ok_or(ChannelError::NoSealedDispatcher)?;
        let _ = server_disp;

        let idx = self.activations.len();
        let cookie = self.next_poll_cookie;
        self.next_poll_cookie += 1;
        let phase = if enter_immediately {
            ActivationPhase::Active {
                poll_cookie: cookie,
                in_critical_section: false,
            }
        } else {
            ActivationPhase::Suspended {
                continuation_id: cookie,
            }
        };
        let act_id = ActivationId {
            index: idx,
            generation: 1,
        };
        // Pre-allocate region slot AND active_stack BEFORE mutating guest count or call link (OOM atomic!).
        if enter_immediately {
            self.ensure_region_slot(donor_region, budget)?;
            if let Some(st) = self.threads.get_mut(server_thread.0) {
                st.active_stack
                    .try_push(act_id, budget)
                    .map_err(|_| ChannelError::OutOfMemory)?;
            }
        }
        if self
            .activations
            .try_push(
                ActivationRecord {
                    generation: 1,
                    call_id,
                    server_thread,
                    donor_thread,
                    donor_region,
                    parent_activation: parent_act,
                    donated_priority: donated_prio,
                    depth,
                    phase,
                    counted_as_guest: enter_immediately,
                    detached_once: false,
                    private_release_count: 0,
                },
                budget,
            )
            .is_err()
        {
            if enter_immediately && let Some(st) = self.threads.get_mut(server_thread.0) {
                let _ = st.active_stack.pop();
            }
            return Err(ChannelError::OutOfMemory);
        }

        if let Some(c) = self.calls.get_mut(call_id.0) {
            c.adopted_activation = Some(act_id);
        }
        if enter_immediately {
            if let Some(g) = self.region_guests.get_mut(donor_region) {
                *g += 1;
            }
            if let Some(st) = self.threads.get_mut(server_thread.0)
                && donated_prio > st.effective_priority
            {
                st.effective_priority = donated_prio;
            }
        }
        Ok(act_id)
    }

    /// Mark whether the currently entered poll frame is inside an unregistered critical section.
    pub fn set_critical_section(
        &mut self,
        act_id: ActivationId,
        in_cs: bool,
    ) -> Result<(), ChannelError> {
        let act = self
            .activations
            .get_mut(act_id.index)
            .ok_or(ChannelError::InvalidActivation)?;
        if act.generation != act_id.generation {
            return Err(ChannelError::ActivationFenced);
        }
        match &mut act.phase {
            ActivationPhase::Active {
                in_critical_section,
                ..
            } => {
                *in_critical_section = in_cs;
                Ok(())
            }
            _ => Err(ChannelError::ActivationFenced),
        }
    }

    /// `cx_exit(SUSPEND)` (`fos-hh7k`): detach only the active poll frame, drop guest count
    /// while parked, and record an isolated continuation while keeping the call handle alive.
    pub fn cx_exit_suspend(
        &mut self,
        server: ThreadId,
        act_id: ActivationId,
    ) -> Result<u64, ChannelError> {
        let (donor_region, cont_id) = {
            let act = self
                .activations
                .get_mut(act_id.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.generation != act_id.generation {
                return Err(ChannelError::ActivationFenced);
            }
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            match act.phase {
                ActivationPhase::Active {
                    poll_cookie,
                    in_critical_section,
                } => {
                    if in_critical_section {
                        return Err(ChannelError::SuspensionInCriticalSection);
                    }
                    act.phase = ActivationPhase::Suspended {
                        continuation_id: poll_cookie,
                    };
                    let was_counted = act.counted_as_guest;
                    act.counted_as_guest = false;
                    (
                        if was_counted {
                            Some(act.donor_region)
                        } else {
                            None
                        },
                        poll_cookie,
                    )
                }
                _ => return Err(ChannelError::ActivationFenced),
            }
        };
        if let Some(reg) = donor_region
            && let Some(g) = self.region_guests.get_mut(reg)
        {
            *g = g.saturating_sub(1);
        }
        self.pop_activation_from_thread(server, act_id);
        Ok(cont_id)
    }

    /// `cx_enter` / resume a suspended activation (`fos-hh7k`): refuses concurrent entry and
    /// refuses stale/fenced activations WITHOUT falling back to home privileges!
    pub fn cx_enter_activation(
        &mut self,
        server: ThreadId,
        act_id: ActivationId,
        budget: &mut AllocBudget,
    ) -> Result<u64, ChannelError> {
        self.ensure_not_fenced_tombstone(server)?;
        let (donor_region, donated_prio) = {
            let act = self
                .activations
                .as_slice()
                .get(act_id.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.generation != act_id.generation {
                return Err(ChannelError::ActivationFenced);
            }
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            // Also verify call itself is still pending!
            let call = self
                .calls
                .as_slice()
                .get(act.call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if call.terminal.is_some() {
                return Err(ChannelError::ActivationFenced);
            }
            match act.phase {
                ActivationPhase::Active { .. } => {
                    return Err(ChannelError::ConcurrentActivationEntry);
                }
                ActivationPhase::Suspended { .. } => (act.donor_region, act.donated_priority),
                ActivationPhase::DetachedCancelled { .. }
                | ActivationPhase::Finished
                | ActivationPhase::Quarantined => return Err(ChannelError::ActivationFenced),
            }
        };

        let cookie = self.next_poll_cookie;
        self.next_poll_cookie += 1;
        self.ensure_region_slot(donor_region, budget)?;
        if let Some(st) = self.threads.get_mut(server.0) {
            st.active_stack
                .try_push(act_id, budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
            if donated_prio > st.effective_priority {
                st.effective_priority = donated_prio;
            }
        }
        if let Some(g) = self.region_guests.get_mut(donor_region) {
            *g += 1;
        }
        if let Some(act) = self.activations.get_mut(act_id.index) {
            act.phase = ActivationPhase::Active {
                poll_cookie: cookie,
                in_critical_section: false,
            };
            act.counted_as_guest = true;
        }
        Ok(cookie)
    }

    /// `cx_exit(FINISH)` (`§10.4`): validates activation generation & terminal/tombstone state,
    /// prevents double-finish, and returns ONLY to the kernel-held supervisor continuation.
    pub fn cx_exit_finish(
        &mut self,
        server: ThreadId,
        act_id: ActivationId,
    ) -> Result<u64, ChannelError> {
        let supervisor_cont = self
            .threads
            .as_slice()
            .get(server.0)
            .ok_or(ChannelError::InvalidThread)?
            .dispatcher
            .ok_or(ChannelError::NoSealedDispatcher)?
            .supervisor_continuation;

        let donor_region = {
            let act = self
                .activations
                .as_slice()
                .get(act_id.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            // Strictly validate generation and forbid finishing an already-Finished/Quarantined activation!
            if act.generation != act_id.generation
                || matches!(
                    act.phase,
                    ActivationPhase::Finished | ActivationPhase::Quarantined
                )
            {
                return Err(ChannelError::ActivationFenced);
            }
            let call = self
                .calls
                .as_slice()
                .get(act.call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            let is_tombstone = matches!(act.phase, ActivationPhase::DetachedCancelled { .. });
            if call.terminal.is_none() && !is_tombstone {
                return Err(ChannelError::FinishRequiresTerminalOrHandoff);
            }
            if act.counted_as_guest {
                Some(act.donor_region)
            } else {
                None
            }
        };
        if let Some(reg) = donor_region
            && let Some(g) = self.region_guests.get_mut(reg)
        {
            *g = g.saturating_sub(1);
        }
        if let Some(act) = self.activations.get_mut(act_id.index) {
            act.counted_as_guest = false;
            act.phase = ActivationPhase::Finished;
            act.generation += 1;
        }
        self.pop_activation_from_thread(server, act_id);
        Ok(supervisor_cont)
    }

    /// Under a `DetachedCancelled` tombstone, allow ONLY registered private release operations
    /// (e.g. releasing a server mutex key during Rust Drop), validating generation + supervisory
    /// progress deadline and spending ONLY server reserved grace!
    pub fn tombstone_private_release(
        &mut self,
        server: ThreadId,
        tomb_id: ActivationId,
        release_key: u64,
        grace_cpu_cost: u64,
    ) -> Result<(), ChannelError> {
        let allowed = self
            .threads
            .as_slice()
            .get(server.0)
            .ok_or(ChannelError::InvalidThread)?
            .private_release_keys
            .as_slice()
            .contains(&release_key);
        if !allowed {
            return Err(ChannelError::DetachedCancelledOnlyReleaseAllowed);
        }
        let now = self.now_ns;
        let mut quarantined_restart = false;
        {
            let act = self
                .activations
                .get_mut(tomb_id.index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            if act.generation != tomb_id.generation {
                return Err(ChannelError::ActivationFenced);
            }
            match &mut act.phase {
                ActivationPhase::DetachedCancelled {
                    grace_remaining,
                    supervisory_deadline,
                    ..
                } => {
                    if now >= *supervisory_deadline || *grace_remaining < grace_cpu_cost {
                        act.phase = ActivationPhase::Quarantined;
                        act.generation += 1;
                        quarantined_restart = true;
                    } else {
                        *grace_remaining -= grace_cpu_cost;
                        act.private_release_count += 1;
                    }
                }
                _ => return Err(ChannelError::ActivationFenced),
            }
        }
        if quarantined_restart {
            if let Some(st) = self.threads.get_mut(server.0) {
                st.quarantined_restarts += 1;
            }
            // Pop the quarantined tombstone so the restarted server thread is not permanently wedged.
            self.pop_activation_from_thread(server, tomb_id);
            return Err(ChannelError::BudgetExhausted);
        }
        Ok(())
    }

    /// Enter a `DetachedCancelled` tombstone's fenced cleanup continuation for a previously
    /// suspended activation (`fos-hh7k`). Pushes the tombstone onto `server`'s stack so ordinary
    /// sends/calls/donor charges fail closed while registered private release ops can run!
    pub fn enter_fenced_cleanup(
        &mut self,
        server: ThreadId,
        act_index: usize,
        budget: &mut AllocBudget,
    ) -> Result<(ActivationId, u64), ChannelError> {
        let (tomb_id, fenced_cont) = {
            let act = self
                .activations
                .as_slice()
                .get(act_index)
                .ok_or(ChannelError::InvalidActivation)?;
            if act.server_thread != server {
                return Err(ChannelError::InvalidThread);
            }
            match act.phase {
                ActivationPhase::DetachedCancelled {
                    fenced_continuation,
                    ..
                } => (
                    ActivationId {
                        index: act_index,
                        generation: act.generation,
                    },
                    fenced_continuation,
                ),
                _ => return Err(ChannelError::ActivationFenced),
            }
        };
        let st = self
            .threads
            .get_mut(server.0)
            .ok_or(ChannelError::InvalidThread)?;
        if !st
            .active_stack
            .as_slice()
            .iter()
            .any(|a| a.index == act_index)
        {
            st.active_stack
                .try_push(tomb_id, budget)
                .map_err(|_| ChannelError::OutOfMemory)?;
        }
        Ok((tomb_id, fenced_cont))
    }

    /// Recompute effective priority from base + remaining active (non-tombstone) donations.
    fn recompute_thread_priority(&mut self, tid: ThreadId) {
        if let Some(t) = self.threads.get_mut(tid.0) {
            let mut max_prio = t.base_priority;
            for &aid in t.active_stack.as_slice() {
                if let Some(ar) = self.activations.as_slice().get(aid.index)
                    && ar.generation == aid.generation
                    && matches!(ar.phase, ActivationPhase::Active { .. })
                    && ar.donated_priority > max_prio
                {
                    max_prio = ar.donated_priority;
                }
            }
            t.effective_priority = max_prio;
        }
    }

    fn pop_activation_from_thread(&mut self, tid: ThreadId, act_id: ActivationId) {
        if let Some(t) = self.threads.get_mut(tid.0)
            && let Some(pos) = t
                .active_stack
                .as_slice()
                .iter()
                .rposition(|a| a.index == act_id.index)
        {
            let n = t.active_stack.len();
            for i in (pos + 1)..n {
                let v = t.active_stack.as_slice()[i];
                if let Some(slot) = t.active_stack.get_mut(i - 1) {
                    *slot = v;
                }
            }
            let _ = t.active_stack.pop();
        }
        self.recompute_thread_priority(tid);
    }

    /// Charge `(cost, cpu)` for work performed by `actor`.
    /// When `actor` has an active adopted activation on top of its stack, charges the DONOR chain!
    /// Never charges donor after the activation is fenced/detached (`fos-bvo4`, `fos-hh7k`).
    pub fn charge_work(
        &mut self,
        actor: ThreadId,
        cost: u64,
        cpu: u64,
        budget: &mut AllocBudget,
    ) -> Result<ThreadId, ChannelError> {
        self.ensure_not_fenced_tombstone(actor)?;
        let (payer_tid, payer_region, call_id) = {
            let t = self
                .threads
                .as_slice()
                .get(actor.0)
                .ok_or(ChannelError::InvalidThread)?;
            if let Some(&top) = t.active_stack.as_slice().last() {
                // Walk adoption chain to the root donor whose budget funds this nested call!
                let mut cur = top;
                let mut hops = 0usize;
                let (mut donor_t, mut donor_r, first_call) = {
                    let a = self
                        .activations
                        .as_slice()
                        .get(cur.index)
                        .ok_or(ChannelError::InvalidActivation)?;
                    if a.generation != cur.generation
                        || !matches!(a.phase, ActivationPhase::Active { .. })
                    {
                        return Err(ChannelError::ActivationFenced);
                    }
                    (a.donor_thread, a.donor_region, Some(a.call_id))
                };
                while let Some(parent) = self.activations.as_slice()[cur.index].parent_activation {
                    hops += 1;
                    if hops > MAX_CHAIN_DEPTH {
                        return Err(ChannelError::DelegationDepthExceeded);
                    }
                    let pa = self
                        .activations
                        .as_slice()
                        .get(parent.index)
                        .ok_or(ChannelError::InvalidActivation)?;
                    if pa.generation != parent.generation
                        || !matches!(
                            pa.phase,
                            ActivationPhase::Active { .. } | ActivationPhase::Suspended { .. }
                        )
                    {
                        return Err(ChannelError::ActivationFenced);
                    }
                    donor_t = pa.donor_thread;
                    donor_r = pa.donor_region;
                    cur = parent;
                }
                (donor_t, donor_r, first_call)
            } else {
                (actor, t.home_region, None)
            }
        };

        // Check donor budget before mutating anything!
        {
            let payer = self
                .threads
                .as_slice()
                .get(payer_tid.0)
                .ok_or(ChannelError::InvalidThread)?;
            if payer.budget_cost < cost || payer.budget_cpu < cpu {
                return Err(ChannelError::BudgetExhausted);
            }
        }
        self.charges
            .try_push(
                ChargeRecord {
                    actor,
                    payer: payer_tid,
                    payer_region,
                    call_id,
                    cost,
                    cpu,
                },
                budget,
            )
            .map_err(|_| ChannelError::OutOfMemory)?;
        if let Some(payer) = self.threads.get_mut(payer_tid.0) {
            payer.budget_cost -= cost;
            payer.budget_cpu -= cpu;
        }
        self.total_cost_charged += cost;
        self.total_cpu_charged += cpu;
        Ok(payer_tid)
    }

    /// Transfer reply authority (`ReplyToken`) to another server thread WITHOUT transferring adoption!
    pub fn transfer_reply_token(
        &mut self,
        from: ThreadId,
        to: ThreadId,
        token: ReplyToken,
    ) -> Result<ReplyToken, ChannelError> {
        self.ensure_not_fenced_tombstone(from)?;
        let to_label = self
            .threads
            .as_slice()
            .get(to.0)
            .ok_or(ChannelError::InvalidThread)?
            .label;
        let client_ep = {
            let c = self
                .calls
                .as_slice()
                .get(token.call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if c.terminal.is_some()
                || c.reply_token_retired
                || c.reply_token_gen != token.generation
            {
                return Err(ChannelError::StaleToken);
            }
            if c.reply_holder != Some(from) {
                return Err(ChannelError::ReplyTokenNotOwned);
            }
            c.client_ep
        };
        let caller_label = self.endpoint(client_ep)?.label;
        if !caller_label.dominates(to_label) {
            return Err(ChannelError::LabelFlowDenied);
        }
        let c = self
            .calls
            .get_mut(token.call_id.0)
            .ok_or(ChannelError::InvalidCall)?;
        c.reply_token_gen += 1;
        c.reply_holder = Some(to);
        Ok(ReplyToken {
            call_id: token.call_id,
            generation: c.reply_token_gen,
        })
    }

    /// Abandon a reply token (`§10.4`):
    /// - If the call is STILL pending, records an `ObligationLeak` fault and settles the caller!
    /// - If the token was already retired by an earlier terminal winner, dropping it is NOT a leak!
    pub fn drop_reply_token(
        &mut self,
        holder: ThreadId,
        token: ReplyToken,
        budget: &mut AllocBudget,
    ) -> Result<bool, ChannelError> {
        let needs_leak = {
            let c = self
                .calls
                .as_slice()
                .get(token.call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if c.terminal.is_some() || c.reply_token_retired {
                return Ok(false); // Retired token is no longer a duty to reply!
            }
            if c.reply_token_gen != token.generation || c.reply_holder != Some(holder) {
                return Err(ChannelError::StaleToken);
            }
            true
        };
        if needs_leak {
            self.leaks
                .try_push(
                    LeakRecord {
                        call_id: token.call_id,
                        holder,
                    },
                    budget,
                )
                .map_err(|_| ChannelError::OutOfMemory)?;
            let _ = self.settle_call_once(token.call_id, CallTerminal::PeerClosed, true);
        }
        Ok(true)
    }

    /// Commit a reply using `ReplyToken` (`fos-wwtn`, `FOS-INV-28`).
    /// Fails with `StaleToken` if any competing winner already settled the call!
    pub fn channel_reply(
        &mut self,
        replier: ThreadId,
        token: ReplyToken,
        payload: &[u8],
        handles: &[HandleTransferItem],
        budget: &mut AllocBudget,
    ) -> Result<(), ChannelError> {
        self.ensure_not_fenced_tombstone(replier)?;
        let (caller_tid, caller_label, server_label, replier_label, max_bytes, max_handles, act_opt) = {
            let replier_label = self
                .threads
                .as_slice()
                .get(replier.0)
                .ok_or(ChannelError::InvalidThread)?
                .label;
            let c = self
                .calls
                .as_slice()
                .get(token.call_id.0)
                .ok_or(ChannelError::InvalidCall)?;
            if c.terminal.is_some()
                || c.reply_token_retired
                || c.reply_token_gen != token.generation
            {
                return Err(ChannelError::StaleToken);
            }
            if c.reply_holder != Some(replier) {
                return Err(ChannelError::ReplyTokenNotOwned);
            }
            let caller_label = self.endpoint(c.client_ep)?.label;
            let server_label = self.endpoint(c.server_ep)?.label;
            let ch = &self.channels.as_slice()[c.server_ep.channel.0];
            (
                c.caller,
                caller_label,
                server_label,
                replier_label,
                ch.max_bytes,
                ch.max_handles,
                c.adopted_activation,
            )
        };
        if !caller_label.dominates(replier_label) || !caller_label.dominates(server_label) {
            return Err(ChannelError::LabelFlowDenied);
        }
        if payload.len() > max_bytes {
            return Err(ChannelError::PayloadTooLarge);
        }
        // Validate handles & allocate before mutating anything!
        let in_flight =
            self.prepare_atomic_handles(replier, caller_label, max_handles, handles, budget)?;
        let reply_payload = MsgPayload::try_from_slice(payload, budget)?;
        let installed = self.install_handles(caller_tid, in_flight.as_slice(), budget)?;
        self.commit_remove_handles(replier, handles);

        let won = self.settle_call_once(
            token.call_id,
            CallTerminal::Replied {
                payload: reply_payload,
                handles: installed,
            },
            false,
        );
        if !won {
            return Err(ChannelError::StaleToken);
        }
        if let Some(act_id) = act_opt {
            let same_server = self
                .activations
                .as_slice()
                .get(act_id.index)
                .is_some_and(|a| a.server_thread == replier);
            if same_server {
                self.fence_child_activations_of(act_id);
                self.retire_activation_cleanly(act_id);
            } else {
                // Transferred reply committed by another thread: fence the original server's
                // activation so it cannot continue under donor charges or ambient home rights!
                self.fence_activation_tree(act_id);
            }
        }
        Ok(())
    }

    /// Fence any nested child calls/activations still attached to `parent_act` when `parent_act`
    /// retires early via `channel_reply`, preventing orphaned child activations or guest leaks.
    fn fence_child_activations_of(&mut self, parent_act: ActivationId) {
        for c_idx in 0..self.calls.len() {
            let is_direct_child = self.calls.as_slice()[c_idx]
                .parent_activation
                .is_some_and(|p| p.index == parent_act.index && p.generation == parent_act.generation);
            if !is_direct_child {
                continue;
            }
            let child_act = self.calls.as_slice()[c_idx].adopted_activation;
            let _ = self.settle_call_once(
                CallId(c_idx),
                CallTerminal::Cancelled(CancelKind::ParentCancelled),
                false,
            );
            if let Some(ca) = child_act {
                self.fence_activation_tree(ca);
            }
        }
    }

    /// `channel_reply_and_receive` (`§10.4`, `§8.6`): reply to one call and immediately park
    /// in the next receive on `scope` (endpoint or bound port) in ONE kernel entry so consecutive
    /// calls stay 100% on the direct-switch path!
    pub fn channel_reply_and_receive(
        &mut self,
        server: ThreadId,
        token: ReplyToken,
        payload: &[u8],
        handles: &[HandleTransferItem],
        next_scope: ReceiveScope,
        budget: &mut AllocBudget,
    ) -> Result<(), ChannelError> {
        self.channel_reply(server, token, payload, handles, budget)?;
        self.park_receive(server, next_scope)?;
        Ok(())
    }

    /// Core winner-takes-all terminal transition (`§10.4`, `FOS-INV-28`).
    /// Returns `true` iff this call won the single terminal transition.
    fn settle_call_once(
        &mut self,
        call_id: CallId,
        terminal: CallTerminal,
        fence_activation: bool,
    ) -> bool {
        let act_opt = {
            let Some(c) = self.calls.get_mut(call_id.0) else {
                return false;
            };
            if c.terminal.is_some() {
                return false;
            }
            c.terminal = Some(terminal);
            c.ack_settled = true;
            c.reply_token_retired = true;
            c.reply_token_gen += 1;
            c.decision_count += 1;
            c.adopted_activation
        };
        if fence_activation && let Some(act_id) = act_opt {
            self.fence_activation_tree(act_id);
        }
        true
    }

    fn retire_activation_cleanly(&mut self, act_id: ActivationId) {
        let (server, donor_reg) = {
            let Some(act) = self.activations.get_mut(act_id.index) else {
                return;
            };
            let reg = if act.counted_as_guest {
                Some(act.donor_region)
            } else {
                None
            };
            act.counted_as_guest = false;
            act.phase = ActivationPhase::Finished;
            act.generation += 1;
            (act.server_thread, reg)
        };
        if let Some(reg) = donor_reg
            && let Some(g) = self.region_guests.get_mut(reg)
        {
            *g = g.saturating_sub(1);
        }
        self.pop_activation_from_thread(server, act_id);
    }

    /// Fence one activation record into a `DetachedCancelled` tombstone. Returns `true` iff it
    /// transitioned from unfenced to detached in this call.
    fn fence_single_activation(&mut self, idx: usize) -> bool {
        let (server_tid, donor_reg, skip_fence) = {
            let Some(act) = self.activations.as_slice().get(idx) else {
                return false;
            };
            (
                act.server_thread,
                if act.counted_as_guest {
                    Some(act.donor_region)
                } else {
                    None
                },
                act.detached_once
                    || matches!(
                        act.phase,
                        ActivationPhase::Finished | ActivationPhase::Quarantined
                    ),
            )
        };
        if skip_fence {
            return false;
        }
        let disp = self
            .threads
            .as_slice()
            .get(server_tid.0)
            .and_then(|t| t.dispatcher);
        let (grace_cpu, sup_win, fenced_cont, rec_unit) = match disp {
            Some(d) => (
                d.reserved_grace_cpu,
                d.supervisory_grace_window,
                d.supervisor_continuation,
                d.recovery_unit_id,
            ),
            None => (0, 0, 0, 0),
        };
        if let Some(reg) = donor_reg
            && let Some(g) = self.region_guests.get_mut(reg)
        {
            *g = g.saturating_sub(1);
        }
        let new_gen = if let Some(act) = self.activations.get_mut(idx) {
            act.generation += 1;
            act.counted_as_guest = false;
            act.detached_once = true;
            act.phase = ActivationPhase::DetachedCancelled {
                grace_remaining: grace_cpu,
                supervisory_deadline: self.now_ns.saturating_add(sup_win),
                fenced_continuation: fenced_cont,
                recovery_unit_id: rec_unit,
            };
            act.generation
        } else {
            0
        };
        // §10.4 DetachedCancelled: if this activation was actively running on `server_tid`'s
        // stack, REPLACE the stack entry in-place with the tombstone so the interrupted thread
        // can NEVER fall back to home privileges before an explicit `cx_exit_finish`!
        // Immediately drop donated priority back to base/remaining active donations.
        if let Some(st) = self.threads.get_mut(server_tid.0) {
            for s_idx in 0..st.active_stack.len() {
                if let Some(entry) = st.active_stack.get_mut(s_idx)
                    && entry.index == idx
                {
                    entry.generation = new_gen;
                }
            }
        }
        self.recompute_thread_priority(server_tid);
        true
    }

    /// Transitively fence `root_act` AND every nested inner activation / call (`fos-bvo4`, `fos-hh7k`)!
    /// Under the SAME generation transition:
    /// - bumps activation generation so any saved/suspended `ActivationId` is immediately stale
    /// - decrements each affected donor region's guest count ONCE (preserving other guests)
    /// - replaces the activation with a `DetachedCancelled` tombstone holding server reserved grace
    /// - settles any nested child calls owned by that activation with `Cancelled(ParentCancelled)`
    ///
    /// Uses a zero-allocation fixed-point sweep so wide fan-out trees (> 32 children) are NEVER truncated!
    fn fence_activation_tree(&mut self, root_act: ActivationId) {
        let _ = self.fence_single_activation(root_act.index);
        let mut progress = true;
        while progress {
            progress = false;
            for c_idx in 0..self.calls.len() {
                let parent_fenced = self.calls.as_slice()[c_idx]
                    .parent_activation
                    .and_then(|p| self.activations.as_slice().get(p.index))
                    .is_some_and(|pa| pa.detached_once);
                if !parent_fenced {
                    continue;
                }
                let child_act = self.calls.as_slice()[c_idx].adopted_activation;
                if self.settle_call_once(
                    CallId(c_idx),
                    CallTerminal::Cancelled(CancelKind::ParentCancelled),
                    false,
                ) {
                    progress = true;
                }
                if let Some(ca) = child_act
                    && self.fence_single_activation(ca.index)
                {
                    progress = true;
                }
            }
            for a_idx in 0..self.activations.len() {
                let should_fence = {
                    let a = &self.activations.as_slice()[a_idx];
                    !a.detached_once
                        && a.parent_activation
                            .and_then(|p| self.activations.as_slice().get(p.index))
                            .is_some_and(|pa| pa.detached_once)
                };
                if should_fence && self.fence_single_activation(a_idx) {
                    progress = true;
                }
            }
        }
    }

    /// Explicit cancellation of a pending call (`fos-hh7k`, `fos-bvo4`).
    pub fn cancel_call(&mut self, call_id: CallId, kind: CancelKind) -> Result<bool, ChannelError> {
        if call_id.0 >= self.calls.len() {
            return Err(ChannelError::InvalidCall);
        }
        Ok(self.settle_call_once(call_id, CallTerminal::Cancelled(kind), true))
    }

    /// Close an endpoint (`fos-wwtn`): peer's pending calls settle with `PeerClosed`! The messages
    /// that wait at this end go, since nobody can receive them any more. Those that it has sent stay.
    pub fn close_endpoint(
        &mut self,
        ep: EndpointRef,
        region_faulted: bool,
    ) -> Result<usize, ChannelError> {
        {
            let st = self.endpoint_mut(ep)?;
            st.phase = if region_faulted {
                EndpointPhase::RegionFaulted
            } else {
                EndpointPhase::Closed
            };
            st.queue = FallibleVec::new();
        }
        let outcome = if region_faulted {
            CallTerminal::ServerPanicked
        } else {
            CallTerminal::PeerClosed
        };
        let mut settled = 0usize;
        for i in 0..self.calls.len() {
            let matches_ep = {
                let c = &self.calls.as_slice()[i];
                c.terminal.is_none() && (c.server_ep == ep || c.client_ep == ep)
            };
            if matches_ep && self.settle_call_once(CallId(i), outcome.clone(), true) {
                settled += 1;
            }
        }
        Ok(settled)
    }

    /// Advance monotonic clock (`fos-bvo4`, `fos-wwtn`): any pending call whose `deadline <= now_ns`
    /// times out immediately even while both caller and server regions remain open!
    pub fn advance_clock(&mut self, new_now_ns: u64) -> usize {
        if new_now_ns > self.now_ns {
            self.now_ns = new_now_ns;
        }
        let mut timed_out = 0usize;
        for i in 0..self.calls.len() {
            let expired = {
                let c = &self.calls.as_slice()[i];
                c.terminal.is_none() && c.deadline <= self.now_ns
            };
            if expired && self.settle_call_once(CallId(i), CallTerminal::TimedOut, true) {
                timed_out += 1;
            }
        }
        timed_out
    }

    /// `DEC-53` shared ring channel upgrade (`fos-1a1ce`).
    /// Both opposite live endpoints MUST call `ring_channel_upgrade` with manifests naming each other,
    /// identical schema/limits/nonce, and valid labels. Upgraded endpoints are strictly non-transferable.
    pub fn ring_channel_upgrade(
        &mut self,
        ep: EndpointRef,
        req: SharedRingUpgradeRequest,
    ) -> Result<bool, ChannelError> {
        let my_owner = self.endpoint(ep)?.owner;
        self.ensure_not_fenced_tombstone(my_owner)?;
        if !req.peer_named_in_manifest {
            return Err(ChannelError::ManifestPeerDenied);
        }
        if req.max_messages == 0 || req.max_bytes == 0 {
            return Err(ChannelError::UpgradeParameterMismatch);
        }
        if req.mode == SharedRingMode::ExplicitMultiLevel && !req.admitted_explicit_multi_level {
            return Err(ChannelError::ExplicitMultiLevelNotAdmitted);
        }
        let peer_ref = self.peer_endpoint_ref(ep)?;
        let (my_lbl, peer_lbl, peer_pending) = {
            let my = self.endpoint(ep)?;
            if my.phase != EndpointPhase::Open {
                return Err(ChannelError::PeerClosed);
            }
            if my.shared_ring_active {
                return Err(ChannelError::UpgradeParameterMismatch);
            }
            let peer = self.endpoint(peer_ref)?;
            if peer.phase != EndpointPhase::Open {
                return Err(ChannelError::PeerClosed);
            }
            if peer.shared_ring_active {
                return Err(ChannelError::UpgradeParameterMismatch);
            }
            (my.label, peer.label, peer.shared_ring_pending)
        };
        if req.mode == SharedRingMode::Ordinary
            && (!peer_lbl.dominates(my_lbl) || !my_lbl.dominates(peer_lbl))
        {
            return Err(ChannelError::LabelFlowDenied);
        }
        if let Some(other) = peer_pending {
            if other.schema_hash != req.schema_hash
                || other.max_messages != req.max_messages
                || other.max_bytes != req.max_bytes
                || other.pairing_nonce != req.pairing_nonce
                || other.mode != req.mode
            {
                return Err(ChannelError::UpgradeParameterMismatch);
            }
            self.endpoint_mut(ep)?.shared_ring_active = true;
            self.endpoint_mut(ep)?.shared_ring_pending = None;
            self.endpoint_mut(peer_ref)?.shared_ring_active = true;
            self.endpoint_mut(peer_ref)?.shared_ring_pending = None;
            return Ok(true);
        }
        self.endpoint_mut(ep)?.shared_ring_pending = Some(req);
        Ok(false)
    }

    /// Attempting to duplicate, transfer, rehome, or remap a `DEC-53` upgraded shared-ring endpoint
    /// MUST always fail closed!
    pub fn transfer_endpoint(&self, ep: EndpointRef) -> Result<(), ChannelError> {
        let st = self.endpoint(ep)?;
        if st.shared_ring_active || st.shared_ring_pending.is_some() {
            return Err(ChannelError::SharedRingNonTransferable);
        }
        Ok(())
    }

    /// Independent invariant oracle covering `FOS-INV-28`, call pairing, no-loss/no-duplication,
    /// capability monotonicity, attribution completeness (`FOS-INV-19`), and guest census accuracy!
    pub fn verify_invariants(&self) -> Result<(), ChannelError> {
        // 1. Call-pairing & single-terminal-decision oracle (`FOS-INV-28`).
        for c in self.calls.as_slice() {
            match &c.terminal {
                None => {
                    if c.decision_count != 0 || c.ack_settled || c.reply_token_retired {
                        return Err(ChannelError::InvariantViolation(
                            "pending call has premature settlement",
                        ));
                    }
                }
                Some(_) => {
                    if c.decision_count != 1 || !c.ack_settled || !c.reply_token_retired {
                        return Err(ChannelError::InvariantViolation(
                            "settled call violated exactly-once terminal decision (FOS-INV-28)",
                        ));
                    }
                }
            }
        }

        // 2. Guest-census exact reconciliation: every region's guest count MUST equal exact count
        // of currently `Active` activations targeting that region!
        for reg_idx in 0..self.region_guests.len() {
            let expected: u32 = self
                .activations
                .as_slice()
                .iter()
                .filter(|a| a.donor_region == reg_idx && a.counted_as_guest)
                .count() as u32;
            let actual = self.region_guests.as_slice()[reg_idx];
            if expected != actual {
                return Err(ChannelError::InvariantViolation(
                    "region guest census diverged from active activations",
                ));
            }
        }
        // Suspended / DetachedCancelled / Finished activations MUST NEVER be counted as active guests!
        for a in self.activations.as_slice() {
            let should_count = matches!(a.phase, ActivationPhase::Active { .. });
            if a.counted_as_guest != should_count {
                return Err(ChannelError::InvariantViolation(
                    "activation guest flag mismatched phase",
                ));
            }
        }

        // 3. Capability monotonicity & no-duplication across ALL handle tables + in-flight queues
        // (zero fixed-size cap, zero allocation).
        for (ti, t) in self.threads.as_slice().iter().enumerate() {
            for (si, slot) in t.handles.as_slice().iter().enumerate() {
                if !slot.occupied {
                    continue;
                }
                if !slot.rights.is_subset_of(slot.origin_rights) {
                    return Err(ChannelError::InvariantViolation(
                        "capability monotonicity violated in thread table",
                    ));
                }
                // Check duplicates against later slots in same/other thread tables.
                for (tj, other_t) in self.threads.as_slice().iter().enumerate().skip(ti) {
                    let start_s = if tj == ti { si + 1 } else { 0 };
                    for other_s in other_t.handles.as_slice().iter().skip(start_s) {
                        if other_s.occupied && other_s.object_id == slot.object_id {
                            return Err(ChannelError::InvariantViolation(
                                "duplicate handle object across tables",
                            ));
                        }
                    }
                }
                // Check duplicates against all in-flight channel queues.
                for ch in self.channels.as_slice() {
                    for ep in [&ch.ep_a, &ch.ep_b] {
                        for msg in ep.queue.as_slice() {
                            for h in msg.handles.as_slice() {
                                if h.object_id == slot.object_id {
                                    return Err(ChannelError::InvariantViolation(
                                        "handle duplicated between table and in-flight queue",
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        for (ci, ch) in self.channels.as_slice().iter().enumerate() {
            for (ei, ep) in [&ch.ep_a, &ch.ep_b].into_iter().enumerate() {
                for (mi, msg) in ep.queue.as_slice().iter().enumerate() {
                    for (hi, h) in msg.handles.as_slice().iter().enumerate() {
                        if !h.rights.is_subset_of(h.origin_rights) {
                            return Err(ChannelError::InvariantViolation(
                                "capability monotonicity violated in queue",
                            ));
                        }
                        // Check uniqueness against later handles in same/later queues.
                        for (cj, och) in self.channels.as_slice().iter().enumerate().skip(ci) {
                            let start_e = if cj == ci { ei } else { 0 };
                            for (ej, oep) in
                                [&och.ep_a, &och.ep_b].into_iter().enumerate().skip(start_e)
                            {
                                let start_m = if cj == ci && ej == ei { mi } else { 0 };
                                for (mj, omsg) in
                                    oep.queue.as_slice().iter().enumerate().skip(start_m)
                                {
                                    let start_h = if cj == ci && ej == ei && mj == mi {
                                        hi + 1
                                    } else {
                                        0
                                    };
                                    for oh in omsg.handles.as_slice().iter().skip(start_h) {
                                        if oh.object_id == h.object_id {
                                            return Err(ChannelError::InvariantViolation(
                                                "duplicate handle object across in-flight queues",
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Places in the queues (`fos-7jp8h`). Both ends of a channel are in one generation. An
        // end keeps a place for each permit of its peer that is not used, and what is kept fits in
        // the queue beside the messages.
        for (index, ch) in self.channels.as_slice().iter().enumerate() {
            let generation = ch.ep_a.generation;
            if generation != ch.ep_b.generation {
                return Err(ChannelError::InvariantViolation(
                    "two generations in one channel",
                ));
            }
            for (ep, side) in [(&ch.ep_a, EndpointSide::B), (&ch.ep_b, EndpointSide::A)] {
                let sender_ep = EndpointRef {
                    channel: ChannelId(index),
                    side,
                    generation,
                };
                let permits = self.permits.as_slice().iter();
                let kept = permits
                    .filter(|permit| !permit.used && permit.sender_ep == sender_ep)
                    .count();
                if ep.reserved_permits != kept {
                    return Err(ChannelError::InvariantViolation(
                        "places kept for other permits than there are",
                    ));
                }
                if ep.queue.len() + kept > ch.max_messages {
                    return Err(ChannelError::InvariantViolation(
                        "more messages and permits than places",
                    ));
                }
            }
        }

        // 5. Attribution completeness (`FOS-INV-19`): sum of attributed charges == total charged!
        let mut sum_cost = 0u64;
        let mut sum_cpu = 0u64;
        for ch in self.charges.as_slice() {
            sum_cost = sum_cost.saturating_add(ch.cost);
            sum_cpu = sum_cpu.saturating_add(ch.cpu);
        }
        if sum_cost != self.total_cost_charged || sum_cpu != self.total_cpu_charged {
            return Err(ChannelError::InvariantViolation(
                "attribution sum diverged from total charges",
            ));
        }
        Ok(())
    }

    /// Run a deterministic `PL-ipc` consecutive server-loop direct-switch probe (`fos-1a1ce`).
    pub fn run_pl_ipc_direct_switch_loop(
        &mut self,
        client_ep: EndpointRef,
        server_ep: EndpointRef,
        server_tid: ThreadId,
        server_scope: ReceiveScope,
        iterations: u64,
        budget: &mut AllocBudget,
    ) -> Result<PlIpcReport, ChannelError> {
        self.park_receive(server_tid, server_scope)?;
        let start_trace = self.dispatch_trace.len();
        for i in 0..iterations {
            let req_bytes = i.to_le_bytes();
            let (call_id, _path) =
                self.channel_call(client_ep, &req_bytes, &[], u64::MAX, budget)?;
            let msg = self
                .channel_receive(server_ep, budget)?
                .ok_or(ChannelError::InvalidCall)?;
            let rtok = msg.reply_token.ok_or(ChannelError::StaleToken)?;
            self.charge_work(server_tid, 1, 10, budget)?;
            let rep_bytes = (i + 1).to_le_bytes();
            self.channel_reply_and_receive(
                server_tid,
                rtok,
                &rep_bytes,
                &[],
                server_scope,
                budget,
            )?;
            let term = self
                .call_terminal(call_id)?
                .ok_or(ChannelError::InvalidCall)?;
            match term {
                CallTerminal::Replied { payload, .. } if payload.as_slice() == rep_bytes => {}
                _ => return Err(ChannelError::InvariantViolation("PL-ipc reply mismatch")),
            }
        }
        let mut direct = 0u64;
        let mut queued = 0u64;
        for d in &self.dispatch_trace.as_slice()[start_trace..] {
            match d {
                DispatchPath::DirectSwitch { .. } => direct += 1,
                DispatchPath::QueuedFallback { .. } => queued += 1,
            }
        }
        let pct = (direct * 100).checked_div(iterations).unwrap_or(0);
        Ok(PlIpcReport {
            calls_completed: iterations,
            direct_switches: direct,
            queued_fallbacks: queued,
            direct_switch_pct: pct,
        })
    }
}

/// Expose `SlotGeneration` helper check for tests verifying handle slot generation bumps.
pub const fn next_slot_generation(g: SlotGeneration) -> SlotGeneration {
    SlotGeneration(g.0 + 1)
}
