//! Runnable CLI harness for `NUC.02` (`fos-yvfi6`, `fos-vn5h`, `fos-wcev`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::env;
use std::process::ExitCode;

mod nuc02_steps;

use fos_frame_sync::{AllocBudget, PAGE_SIZE, PAGE_SIZE_4K, PAGE_SIZE_16K};
use fos_nucleus_object::{HandleValue, ObjectKind, RegionPhase, Rights};

/// Non-page scenario buffer/grant/datagram byte sizes used across CLI lab drills.
const SCENARIO_CHANNEL_MAX_BYTES: usize = fos_nucleus_region::channel::DEFAULT_MAX_MSG_BYTES;
const SCENARIO_GRANT_MAX_BYTES: u64 = 4096;
const SCENARIO_BUF_BYTES: u32 = 4096;
const SCENARIO_DMA_BYTES: u64 = 4096;
const SCENARIO_DATAGRAM_BYTES: usize = 4096;
const SCENARIO_MSIX_REG_LEN: u64 = 0x1000;
const SCENARIO_ELF_ENTRY_OFF: u64 = PAGE_SIZE_4K;
use fos_nucleus_region::block_ring::{
    BlockDeviceRuntime, BlockOp, BlockSqe, BlockStatus, IoPriority, SIM_BLOCK_BYTES,
    VOL_RIGHT_FLUSH, VOL_RIGHT_READ, VOL_RIGHT_WRITE, VolumeCapability,
};
use fos_nucleus_region::bootfs::{
    BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, BootfsInput, MODE_EXEC, MODE_READ, MODE_WRITE,
    build_bootfs,
};
use fos_nucleus_region::channel::{
    ActivationPhase, CallId, CallTerminal, ChannelError, DirectSwitchDecline, DispatchPath,
    EndpointRef, HandleTransferItem, IpcRuntime, PortKey, ReceiveScope, ReplyToken,
    SealedDispatcherProfile, SharedRingMode, SharedRingUpgradeRequest, ThreadConfig, ThreadId,
};
use fos_nucleus_region::containment::{
    ComponentFaultKind, ComponentLintProfile, ContainmentError, ContainmentRuntime, InstanceState,
    PivotStep, check_component_lint,
};
use fos_nucleus_region::cx::{
    CxError, CxManager, CxWire, DEADLINE_NEVER, DeriveRequest, EffectMask, EnforcementMode,
    LabelSet, PrincipalKind, PrincipalRef, reference_derive_limits,
};
use fos_nucleus_region::elf_loader::{
    AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_GID, AT_NULL, AT_PAGESZ, AT_SYSINFO_EHDR, AT_UID,
    DEFAULT_PIE_LOAD_BIAS, ET_DYN, ET_EXEC, ElfError, LoaderResourceLedger, PF_R, PF_W, PF_X,
    ProgramStart, TargetIsa, TlsThreadRuntime, build_initial_stack, build_minimal_elf64_image,
    load_static_elf64, release_staged_elf, verify_vdso_elf64_image,
};
use fos_nucleus_region::evidence::{
    AUDIT_RECORD_BYTES, AuditKind, EffectClass, EnumerationCut, EvidenceError, EvidenceRuntime,
    Tracepoint,
};
use fos_nucleus_region::finalizer::{
    ActorDisposition, BudgetPacer, FinalizerError, FinalizerRuntime, GuestPhase,
    PREEMPTION_POINT_BOUND, PerCpuEscrow, TEARDOWN_RESERVE_PER_MAPPING,
};
use fos_nucleus_region::gateway::{
    AbiErr, AbiOutcome, ControlPage, GATEWAY_STUB_STRIDE, GatewayDispatcher, GatewayMapping,
    NATIVE_ABI_VERSION, NATIVE_CALL_TABLE, Personality, ProcessSpace, RetryClass, TeamPage,
    TrapDisposition, TrapRequest, bounded_team_deferral_ns, gateway_checkpoint, gateway_clock_read,
    run_abi_fuzz_campaign,
};
use fos_nucleus_region::graft_sockets::{
    GraftStreamSocket, SHUT_WR, SockAddrIn, run_busybox_http_fetch,
};
use fos_nucleus_region::init_supervisor::{
    AuditEventKind, InitSupervisor, RestartPolicy, ServiceLifecycle, ServiceManifest,
};
use fos_nucleus_region::labels::{
    CAT_PUBLIC, CAT_REPO_FIRST_PARTY, CAT_SECRET_CRED, Clearance, EndorsementReceipt, InfoLabel,
    Integrity, LabelError, LabelPolicyEngine, SinkPolicy, TAINT_EXTERNAL_TEXT, TAINT_NONE,
    TAINT_PII,
};
use fos_nucleus_region::net_proto::scripts::{
    ParserTarget, parse_packet_script, run_packet_script, run_parser_fuzz_campaign,
};
use fos_nucleus_region::net_proto::{
    ARP_LEN, ArpPacket, ETHERTYPE_IPV4, EthHeader, FlowOwner, IpFamily, MAX_REASSEMBLY_BYTES,
    NeighborTable, NetError, PROTO_TCP, PROTO_UDP, PacketPool, ReassemblyTable, TcpEndpoint,
    TcpState, decode_tcp_ipv4, decode_udp_ipv4, deliver_icmp_to_matching_flow, encode_arp,
    encode_eth, encode_icmp_error, encode_ipv4, encode_tcp_ipv4, encode_udp_ipv4,
};
use fos_nucleus_region::page_cache::{
    CACHE_PAGE_BYTES, CacheError, FaultAction, FrameLifecycle, PageCacheRuntime, VmoKind,
    WaiterState, WritebackOutcome,
};
use fos_nucleus_region::process::{
    MAPPING_BYTES, ProcessError, ProcessHygiene, ProcessManager, ProcessMapping, SpawnHandleEntry,
    SpawnParent, SpawnSpec,
};
use fos_nucleus_region::ring::{
    CompletionRing, CqeError, CqeStatus, DelegatedCxSlot, OpId, PollingBinding, RegBufState,
    RingError, RingPageLayout, SQE_FLAG_EXPLICIT_CX, SQE_FLAG_LINK, Sqe, SqeOp, ring_distance,
    ring_slot,
};
use fos_nucleus_region::service_route::{Ended, Instance, RequestEnd, RouteError, ServiceRoute};
use fos_nucleus_region::vfs::{NodeKind, PosixCred, ProbeState, VfsError, VfsRuntime};
use fos_nucleus_region::virtqueue_guard::{
    DmaDirection, GuardDescRequest, GuardError, MAX_GPU_SG_PAGES, MsixWindow, TransportMode,
    VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_RING_INDIRECT_DESC, VIRTIO_F_RING_PACKED,
    VIRTIO_F_VERSION_1, VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_MQ, VirtioDeviceClass, VirtqueueGuard,
};
use fos_nucleus_region::warden::{
    ApprovalGrant, DecisionContext, DecisionOutcome, DecisionReason,
    EffectClass as WardenEffectClass, EffectCommitment, EffectFamily, EffectIdentity,
    EffectProposal, ExecutionProvenance, HostedPolicyAdapter, IndependentReceiver, IntentLog,
    MediationPosture, ReceiptOutcome, RepoRefScope, ResolvedTarget, RetryResolution, StandingGrant,
    WardenEngine, WardenError, compute_identity_hash, pure_decide,
};
use fos_nucleus_region::zone::{
    AutonomyGrades, ChildZoneSpec, DescriptorTransferRequest, DomainIsolationMask,
    ExecutablePolicy, NativeZonePlane, NetworkCapKind, RaceOrder, ReservationState, ZoneCapGrant,
    ZoneError, ZoneEventKind, ZoneId, ZoneLimitUpdate, ZoneLimits, ZoneManager, ZoneRole,
    ZoneTemplate, ZoneTemplateKind,
};
use fos_nucleus_region::{
    Budget, CancelKind, CleanupState, ObligationDecision, Payer, ROOT_REGION, RegionError,
    RegionOp, RegionOutcome, RegionReply, RegionRuntime, SUPPORTED_PAGE_SIZES, Traffic,
};

/// Exact two-granule (4 KiB & 16 KiB) hand-worked 12-unit cost trace (`fos-vn5h`).
fn run_hand_worked_12_unit(page_size: u32) -> Result<String, String> {
    let mut budget = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, page_size, &mut budget)
        .map_err(|e| format!("init({page_size}) failed: {e:?}"))?;

    let mut trace_lines = Vec::new();
    let ops: [(RegionOp, Result<RegionReply, RegionError>); 15] = [
        (RegionOp::Carve(ROOT_REGION, 5), Ok(RegionReply::Child(1))),
        (RegionOp::Carve(ROOT_REGION, 8), Err(RegionError::Exhausted)),
        (RegionOp::Spend(1, 2), Ok(RegionReply::Done)),
        (RegionOp::Reserve(1, 1), Ok(RegionReply::Permit(0))),
        (
            RegionOp::Create(1, 42),
            Ok(RegionReply::Handle(HandleValue::new(0, 1))),
        ),
        (
            RegionOp::Duplicate(HandleValue::new(0, 1), Rights::READ),
            Ok(RegionReply::Handle(HandleValue::new(1, 1))),
        ),
        (
            RegionOp::Write(HandleValue::new(1, 1), 99),
            Err(RegionError::Denied),
        ),
        (
            RegionOp::Read(HandleValue::new(1, 1)),
            Ok(RegionReply::Value(42)),
        ),
        (RegionOp::Cancel(1), Ok(RegionReply::Done)),
        (RegionOp::Drain(1), Ok(RegionReply::Done)),
        (RegionOp::Abort(0), Ok(RegionReply::Done)),
        (RegionOp::Finalize(1), Ok(RegionReply::Done)),
        (RegionOp::Close(1), Ok(RegionReply::Done)),
        (
            RegionOp::Read(HandleValue::new(0, 1)),
            Err(RegionError::Stale),
        ),
        (
            RegionOp::Read(HandleValue::new(1, 1)),
            Err(RegionError::Stale),
        ),
    ];

    for (step_idx, (op, expected)) in ops.into_iter().enumerate() {
        let actual = rt.step(op, &mut budget);
        if actual != expected {
            return Err(format!(
                "page_size={page_size} step={} op={op:?}: expected {expected:?}, got {actual:?}",
                step_idx + 1
            ));
        }
        rt.verify_invariants().map_err(|v| {
            format!(
                "page_size={page_size} step={} invariant={v:?}",
                step_idx + 1
            )
        })?;
        let root = &rt.accounts()[ROOT_REGION];
        let child = &rt.accounts()[1];
        trace_lines.push(format!(
            "step={} op={op:?} reply={actual:?} root={}/{} child_phase={:?}",
            step_idx + 1,
            root.free,
            root.spent,
            child.phase
        ));
    }

    let root = &rt.accounts()[ROOT_REGION];
    let child = &rt.accounts()[1];
    let census = rt.census();
    if root.free != 10
        || root.spent != 2
        || root.escrow != 0
        || child.phase != RegionPhase::Closed
        || child.tombstone.is_none()
        || child.tombstone.unwrap().outcome != RegionOutcome::Cancelled(CancelKind::User)
        || census.live_regions != 1
        || census.closed_tombstones != 1
        || census.live_handles != 0
        || census.reserved_obligations != 0
    {
        return Err(format!(
            "unexpected terminal state: root={root:?} child={child:?} census={census:?}"
        ));
    }
    Ok(trace_lines.join("\n"))
}

fn cmd_hand_worked() -> Result<(), String> {
    let trace_4k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[0])?;
    let trace_16k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[1])?;
    if trace_4k != trace_16k {
        return Err("4 KiB and 16 KiB replay traces diverged!".into());
    }
    // This fixture has no page charges. fos-refine compares actual buffer
    // registrations separately against the lab's per-granule intervals.
    let repeat_4k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[0])?;
    let repeat_16k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[1])?;
    if repeat_4k != trace_4k || repeat_16k != trace_16k {
        return Err("replay was non-deterministic!".into());
    }
    println!(
        "{{\"check\":\"hand-worked\",\"status\":\"passed\",\"page_sizes\":[4096,16384],\"root_free\":10,\"root_spent\":2,\"tombstones\":1,\"cost_trace_equal\":true,\"replayed_profiles\":2}}"
    );
    Ok(())
}

/// Exercise funded close reserves, guest scopes, leak injection (`ObligationLeaked`),
/// deadline cancellation, grace exhaustion -> `ForcedFinalizationRequired`, and resurrection refusal.
fn cmd_scenario() -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let root_budget = Budget {
        cost: 20,
        cpu: 30,
        traffic: Traffic {
            io_bytes: 1000,
            io_ops: 20,
            network_bytes: 500,
            audit_bytes: 250,
        },
        memory_guarantee: 20,
        memory_limit: 20,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root_budget, true, PAGE_SIZE as u32, &mut budget)
        .map_err(|e| format!("root init failed: {e:?}"))?;

    // Carve child 1 (with user grace = 2 CPU) and sibling 2.
    let child_budget = Budget {
        cost: 6,
        cpu: 10,
        traffic: Traffic {
            io_bytes: 200,
            io_ops: 4,
            network_bytes: 100,
            audit_bytes: 50,
        },
        memory_guarantee: 6,
        memory_limit: 10,
        priority_ceiling: 9, // capped to parent's 4
        deadline: 80,
    };
    let c1 = match rt.step(RegionOp::CarveWithGrace(0, child_budget, 2), &mut budget) {
        Ok(RegionReply::Child(id)) => id,
        other => return Err(format!("carve c1 failed: {other:?}")),
    };
    if rt.accounts()[c1].grant.priority_ceiling != 4 {
        return Err("priority ceiling was not capped by meet".into());
    }
    let c2 = match rt.step(RegionOp::CarveBudget(0, child_budget), &mut budget) {
        Ok(RegionReply::Child(id)) => id,
        other => return Err(format!("carve c2 failed: {other:?}")),
    };

    // Member of c1 enters guest scope in c2, spends guest CPU + traffic, queues service turn, then exits while holding permit!
    let gid = match rt.step(
        RegionOp::EnterGuest {
            home: c1,
            region: c2,
        },
        &mut budget,
    ) {
        Ok(RegionReply::Entered(g)) => g,
        other => return Err(format!("enter guest failed: {other:?}")),
    };
    rt.step(RegionOp::SpendGuestCpu(gid, 1), &mut budget)
        .map_err(|e| format!("spend guest cpu failed: {e:?}"))?;
    let svc_ticket = match rt.step(RegionOp::QueueService(Payer::Guest(gid)), &mut budget) {
        Ok(RegionReply::Queued(t)) => t,
        other => return Err(format!("queue service failed: {other:?}")),
    };
    rt.step(RegionOp::LeaveGuest(gid), &mut budget)
        .map_err(|e| format!("leave guest failed: {e:?}"))?;

    // Reserve a permit in c1, cancel c1, drain until tick 50, spend 1 grace unit, then exit holding permit -> ObligationLeaked!
    let permit = match rt.step(RegionOp::Reserve(c1, 2), &mut budget) {
        Ok(RegionReply::Permit(t)) => t,
        other => return Err(format!("reserve failed: {other:?}")),
    };
    rt.step(RegionOp::Cancel(c1), &mut budget)
        .map_err(|e| format!("cancel c1 failed: {e:?}"))?;
    rt.step(RegionOp::DrainUntil(c1, 50), &mut budget)
        .map_err(|e| format!("drain until failed: {e:?}"))?;
    rt.step(RegionOp::SpendCleanup(c1, 1), &mut budget)
        .map_err(|e| format!("spend cleanup failed: {e:?}"))?;
    let exit_reply = rt
        .step(RegionOp::ExitMember(c1), &mut budget)
        .map_err(|e| format!("exit member failed: {e:?}"))?;
    if exit_reply != (RegionReply::Exited { leaked: 1 }) {
        return Err(format!("expected 1 leak on exit, got {exit_reply:?}"));
    }
    if rt.leak_faults().len() != 1 || rt.leak_faults()[0].ticket != permit {
        return Err(format!("leak fault missing: {:?}", rt.leak_faults()));
    }
    if rt.obligations()[permit].decision != ObligationDecision::Leaked {
        return Err("permit not marked Leaked".into());
    }

    // Complete c1 close and verify resurrection refusal!
    rt.step(RegionOp::Finalize(c1), &mut budget)
        .map_err(|e| format!("finalize c1 failed: {e:?}"))?;
    rt.step(RegionOp::Close(c1), &mut budget)
        .map_err(|e| format!("close c1 failed: {e:?}"))?;
    if rt.step(RegionOp::Spend(c1, 1), &mut budget) != Err(RegionError::Closing)
        || rt.step(RegionOp::Carve(c1, 1), &mut budget) != Err(RegionError::Closing)
        || rt.step(RegionOp::Drain(c1), &mut budget) != Err(RegionError::WrongPhase)
    {
        return Err("closed region permitted resurrection".into());
    }

    // Retire queued service turn on c2, then advance clock to 80 -> deadline cancels c2 automatically!
    rt.step(RegionOp::FinishService(svc_ticket), &mut budget)
        .map_err(|e| format!("finish service failed: {e:?}"))?;
    rt.step(RegionOp::AdvanceTo(80), &mut budget)
        .map_err(|e| format!("advance_to(80) failed: {e:?}"))?;
    if rt.accounts()[c2].phase != RegionPhase::Closing
        || rt.accounts()[c2].first_cancel != Some(CancelKind::Deadline)
    {
        return Err("deadline did not cancel c2".into());
    }
    // DrainUntil past deadline latches Expired -> Finalize returns ForcedFinalizationRequired!
    rt.step(RegionOp::DrainUntil(c2, 80), &mut budget)
        .map_err(|e| format!("drain c2 failed: {e:?}"))?;
    if rt.accounts()[c2].cleanup != CleanupState::Expired
        || rt.step(RegionOp::Finalize(c2), &mut budget)
            != Err(RegionError::ForcedFinalizationRequired)
    {
        return Err("expired drain did not require forced finalization".into());
    }

    rt.verify_invariants()
        .map_err(|v| format!("final invariant check failed: {v:?}"))?;

    println!(
        "{{\"check\":\"scenario\",\"status\":\"passed\",\"obligation_leaks_recorded\":{},\"c1_closed_tombstone\":true,\"resurrection_refused\":true,\"c2_forced_finalization_required\":true}}",
        rt.leak_faults().len()
    );
    Ok(())
}

/// Exact 120-order permutation matrix for one permit with metered grace (`docs/spec/nucleus-objects.md` §LAB.10).
/// Expected exact split: 24 commits + 34 aborts (24 before cancel + 10 during drain) + 15 leaks + 47 cutoff wins = 120!
fn cmd_permit_matrix() -> Result<(), String> {
    let mut perms = Vec::new();
    // Cancel < DrainUntil < ExitMember stay ordered; interleave Commit, Abort, AdvanceTo(10):
    // 6 operations with 3 fixed in relative order => 6! / 3! = 120 orders.
    fn gen_orders(ordered_pos: usize, rem_mask: u8, cur: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
        if ordered_pos == 3 && rem_mask == 0 {
            out.push(cur.clone());
            return;
        }
        if ordered_pos < 3 {
            cur.push(ordered_pos as u8);
            gen_orders(ordered_pos + 1, rem_mask, cur, out);
            cur.pop();
        }
        for bit in 0..3u8 {
            if (rem_mask & (1 << bit)) != 0 {
                cur.push(3 + bit);
                gen_orders(ordered_pos, rem_mask & !(1 << bit), cur, out);
                cur.pop();
            }
        }
    }
    let mut scratch = Vec::with_capacity(6);
    gen_orders(0, 0b111, &mut scratch, &mut perms);
    if perms.len() != 120 {
        return Err(format!("expected 120 permutations, got {}", perms.len()));
    }

    let mut commits = 0usize;
    let mut aborts = 0usize;
    let mut leaks = 0usize;
    let mut still_reserved = 0usize;

    for order in &perms {
        let mut budget = AllocBudget::unlimited();
        let root_b = Budget {
            cost: 12,
            cpu: 10,
            traffic: Traffic::ZERO,
            memory_guarantee: 0,
            memory_limit: u64::MAX,
            priority_ceiling: 8,
            deadline: 100,
        };
        let mut rt = RegionRuntime::with_budget(root_b, false, PAGE_SIZE as u32, &mut budget)
            .map_err(|e| format!("init failed: {e:?}"))?;
        let child_b = Budget {
            cost: 5,
            cpu: 4,
            traffic: Traffic::ZERO,
            memory_guarantee: 0,
            memory_limit: u64::MAX,
            priority_ceiling: 8,
            deadline: 100,
        };
        let c = match rt.step(RegionOp::CarveWithGrace(0, child_b, 2), &mut budget) {
            Ok(RegionReply::Child(id)) => id,
            other => return Err(format!("carve failed: {other:?}")),
        };
        let t = match rt.step(RegionOp::Reserve(c, 1), &mut budget) {
            Ok(RegionReply::Permit(tid)) => tid,
            other => return Err(format!("reserve failed: {other:?}")),
        };
        for &code in order {
            let op = match code {
                0 => RegionOp::Cancel(c),
                1 => RegionOp::DrainUntil(c, 10),
                2 => RegionOp::ExitMember(c),
                3 => RegionOp::Commit(t),
                4 => RegionOp::Abort(t),
                5 => RegionOp::AdvanceTo(10),
                _ => unreachable!(),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "randomized permit-matrix exercises both accepted and refused RegionOps before checking verify_invariants"
            )]
            let _ = rt.step(op, &mut budget);
            rt.verify_invariants()
                .map_err(|v| format!("matrix invariant violation: {v:?}"))?;
        }
        match rt.obligations()[t].decision {
            ObligationDecision::Committed => commits += 1,
            ObligationDecision::Aborted => aborts += 1,
            ObligationDecision::Leaked => leaks += 1,
            ObligationDecision::Reserved => still_reserved += 1,
            ObligationDecision::Retired => {
                return Err("unexpected Retired on SemaphorePermit".into());
            }
        }
    }

    if commits != 24 || aborts != 34 || leaks != 15 || still_reserved != 47 {
        return Err(format!(
            "120-order matrix mismatch: commits={commits} aborts={aborts} leaks={leaks} reserved={still_reserved} (expected 24/34/15/47)"
        ));
    }
    println!(
        "{{\"check\":\"permit-matrix\",\"status\":\"passed\",\"orders\":120,\"commits\":{commits},\"aborts\":{aborts},\"leaks\":{leaks},\"cutoff_reserved\":{still_reserved}}}"
    );
    Ok(())
}

fn cmd_nuc13(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let mut mgr = CxManager::try_new(7);
    let alice = mgr
        .create_principal(PrincipalKind::Agent, 1001, 0xA11C, None, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;
    let svc = mgr
        .create_principal(PrincipalKind::Service, 2001, 0x5E7C, None, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;
    let root_cx = mgr
        .create_root_cx(
            alice,
            0xDEAD_BEEF_CAFE_0001u128,
            10,
            ROOT_REGION,
            500,
            5,
            100,
            1000,
            LabelSet::new(2, 8, 0x01, 1),
            EffectMask::TIME.union(EffectMask::IO),
            EnforcementMode::Strict,
            &mut alloc,
        )
        .map_err(|e| format!("{e:?}"))?;

    match case_id {
        "fos-7lj5-strict-widening-refused" => {
            let req = DeriveRequest {
                child_region: 1,
                effects: EffectMask::ALL, // broader than TIME|IO!
                deadline: 900,            // later than 500!
                priority: 9,              // higher than 5!
                budget_cost: 200,
                budget_cpu: 2000,
                extra_labels: LabelSet::new(1, 10, 0, 1),
                mode: EnforcementMode::Hardened,
            };
            let refused =
                mgr.derive_strict(root_cx, &req, &mut alloc) == Err(CxError::WideningRefused);
            let clamped_id = mgr
                .derive_clamped(root_cx, &req, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let parent_w = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            let child_w = mgr.project_wire(clamped_id).map_err(|e| format!("{e:?}"))?;
            let ref_lim = reference_derive_limits(&parent_w, &req);
            let matches_ref = child_w.effects == ref_lim.effects
                && child_w.deadline == ref_lim.deadline
                && child_w.priority == ref_lim.priority
                && child_w.budget_cost == ref_lim.budget_cost
                && child_w.budget_cpu == ref_lim.budget_cpu
                && child_w.labels == ref_lim.labels
                && child_w.mode == ref_lim.mode;
            if !refused || !matches_ref {
                return Err(format!(
                    "widening/clamp mismatch: refused={refused} matches_ref={matches_ref}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"widening_refused\":true,\"matches_reference\":true}}"
            );
            Ok(())
        }
        "fos-7lj5-property-1000-derived-never-exceeds-parent" => {
            let parent_w = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            let mut seed: u64 = 0x517C_C1B7_2722_0A95;
            for _ in 0..1000 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let req = DeriveRequest {
                    child_region: 1,
                    effects: EffectMask((seed as u32) & 0x1F),
                    deadline: (seed >> 8) % 1200,
                    priority: ((seed >> 20) % 16) as u8,
                    budget_cost: (seed >> 24) % 250,
                    budget_cpu: (seed >> 32) % 2500,
                    extra_labels: LabelSet::new(
                        ((seed >> 40) % 8) as u16,
                        ((seed >> 44) % 12) as u16,
                        ((seed >> 48) as u32) & 0xFF,
                        2,
                    ),
                    mode: if (seed & 1) == 0 {
                        EnforcementMode::Strict
                    } else {
                        EnforcementMode::Hardened
                    },
                };
                let cid = mgr
                    .derive_clamped(root_cx, &req, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let cw = mgr.project_wire(cid).map_err(|e| format!("{e:?}"))?;
                let rf = reference_derive_limits(&parent_w, &req);
                if cw.effects != rf.effects
                    || cw.deadline != rf.deadline
                    || cw.priority != rf.priority
                    || cw.budget_cost != rf.budget_cost
                    || cw.budget_cpu != rf.budget_cpu
                    || cw.labels != rf.labels
                    || cw.mode != rf.mode
                    || !parent_w.effects.contains(cw.effects)
                    || cw.deadline > parent_w.deadline
                    || cw.priority > parent_w.priority
                    || cw.budget_cost > parent_w.budget_cost
                    || cw.budget_cpu > parent_w.budget_cpu
                    || !cw.labels.dominates(parent_w.labels)
                {
                    return Err(format!("property violation at seed {seed}"));
                }
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"iterations\":1000}}"
            );
            Ok(())
        }
        "fos-7lj5-delegation-adoption-guest-and-caller-budget" => {
            let tok = mgr
                .mint_delegation(root_cx, svc, 42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let adopted = mgr
                .cx_adopt(tok, svc, 2, LabelSet::new(1, 9, 0x02, 2), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Double adoption MUST fail!
            let double_rejected = mgr.cx_adopt(tok, svc, 2, LabelSet::default(), &mut alloc)
                == Err(CxError::TokenAlreadyConsumed);
            // Parked adopted Cx does NOT count as active guest yet!
            let parked_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.cx_enter(0, adopted, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let active_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.charge_current(0, 15, 250, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (rem_cost, rem_cpu) = mgr
                .remaining_budget(root_cx)
                .map_err(|e| format!("{e:?}"))?;
            let _ = mgr.cx_exit(0).map_err(|e| format!("{e:?}"))?;
            let exited_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.end_call_adoption(42);
            let post_end_rejected = mgr.cx_enter(0, adopted, &mut alloc) == Err(CxError::CxRevoked);
            let summary = mgr
                .verify_attribution_completeness()
                .map_err(|e| format!("{e:?}"))?;
            mgr.verify_zero_active_guests()
                .map_err(|e| format!("{e:?}"))?;
            if !double_rejected
                || parked_guests != 0
                || active_guests != 1
                || exited_guests != 0
                || rem_cost != 85
                || rem_cpu != 750
                || !post_end_rejected
                || summary.attributed_cost != 15
                || summary.attributed_cpu != 250
            {
                return Err("delegation accounting mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"caller_remaining_cost\":{rem_cost},\"caller_remaining_cpu\":{rem_cpu},\"active_guests\":{active_guests},\"exited_guests\":{exited_guests},\"attributed_cost\":{},\"attributed_cpu\":{}}}",
                summary.attributed_cost, summary.attributed_cpu
            );
            Ok(())
        }
        "fos-mowf-stale-principal-slot-reuse-fenced" => {
            let wire = mgr.send_one_way(root_cx).map_err(|e| format!("{e:?}"))?;
            let encoded = wire.encode_bytes();
            let decoded = CxWire::decode_bytes(&encoded).map_err(|e| format!("{e:?}"))?;
            mgr.validate_wire_identity(&decoded)
                .map_err(|e| format!("{e:?}"))?;
            // Retire alice and reuse the exact same principal slot for mallory!
            mgr.retire_principal(alice).map_err(|e| format!("{e:?}"))?;
            let mallory = mgr
                .create_principal(PrincipalKind::Agent, 9999, 0xBAD, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if mallory.slot != alice.slot || mallory.generation <= alice.generation {
                return Err("expected slot reuse with bumped generation".into());
            }
            let stale_wire_rejected =
                mgr.validate_wire_identity(&decoded) == Err(CxError::StalePrincipalGeneration);
            // Forged wire claiming mallory's generation with alice's stable_id MUST fail!
            let mut forged = decoded;
            forged.principal_chain.entries[0].generation = mallory.generation;
            let forged_rejected =
                mgr.validate_wire_identity(&forged) == Err(CxError::ForgedWireIdentity);
            // Ambient CxWire NEVER confers authority!
            let ambient_rejected =
                mgr.adopt_from_wire_rejected(&decoded) == Err(CxError::WireConfersNoAuthority);
            if !stale_wire_rejected || !forged_rejected || !ambient_rejected {
                return Err(format!(
                    "fencing failed: stale={stale_wire_rejected} forged={forged_rejected} ambient={ambient_rejected}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mowf\",\"case\":\"{case_id}\",\"reused_slot\":{},\"new_gen\":{},\"stale_rejected\":true,\"forged_rejected\":true,\"ambient_rejected\":true}}",
                mallory.slot, mallory.generation
            );
            Ok(())
        }
        "fos-mowf-policy-epoch-and-unattributed-charge-oracle" => {
            let wire = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            mgr.advance_policy_epoch(8);
            let epoch_fenced = mgr.validate_wire_identity(&wire)
                == Err(CxError::PolicyEpochMismatch)
                && mgr.mint_delegation(root_cx, svc, 99, &mut alloc)
                    == Err(CxError::PolicyEpochMismatch);
            // Seeded unattributed charge MUST trip FOS-INV-19 attribution oracle!
            mgr.inject_unattributed_charge_for_test(5, 50);
            let oracle_caught = matches!(
                mgr.verify_attribution_completeness(),
                Err(CxError::AttributionMismatch {
                    attributed_cost: 0,
                    total_cost: 5,
                    attributed_cpu: 0,
                    total_cpu: 50
                })
            );
            if !epoch_fenced || !oracle_caught || DEADLINE_NEVER != u64::MAX {
                return Err(format!(
                    "epoch/oracle control failed: epoch={epoch_fenced} oracle={oracle_caught}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mowf\",\"case\":\"{case_id}\",\"policy_epoch_fenced\":true,\"unattributed_charge_caught\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc13 case `{other}`")),
    }
}

fn default_dispatcher(unit_id: u64, cont: u64, grace: u64) -> SealedDispatcherProfile {
    SealedDispatcherProfile {
        adopt_on_receive: true,
        recovery_unit_id: unit_id,
        supervisor_continuation: cont,
        reserved_grace_cpu: grace,
        supervisory_grace_window: 1000,
    }
}

#[allow(clippy::too_many_arguments)]
fn thread_cfg(
    slot: u32,
    region: usize,
    cpu: u32,
    tag: u64,
    prio: u8,
    cost: u64,
    cpu_b: u64,
    dispatcher: Option<SealedDispatcherProfile>,
) -> ThreadConfig {
    ThreadConfig {
        principal: PrincipalRef {
            slot,
            generation: 1,
            stable_id: 1000 + u64::from(slot),
        },
        home_region: region,
        cpu_id: cpu,
        affinity_mask: 0xFF,
        security_tag: tag,
        smt_sibling_tag: Some(tag),
        team_id: 1,
        lease_epoch: 1,
        priority: prio,
        budget_cost: cost,
        budget_cpu: cpu_b,
        label: LabelSet::new(1, 8, 0, 1),
        dispatcher,
    }
}

fn cmd_nuc07(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-s2ye-atomic-nontransferable-handle-rejection" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 5, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(
                        1,
                        2,
                        0,
                        10,
                        2,
                        100,
                        1000,
                        Some(default_dispatcher(1, 0xA000, 50)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, SCENARIO_CHANNEL_MAX_BYTES, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let valid_h = ipc
                .insert_handle(
                    client,
                    ObjectKind::File,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    LabelSet::new(1, 8, 0, 1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Lease objects are non-transferable by ObjectKind AND lack Rights::TRANSFER!
            let nontransferable_h = ipc
                .insert_handle(
                    client,
                    ObjectKind::Lease,
                    Rights::READ,
                    LabelSet::new(1, 8, 0, 1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let before_valid = ipc
                .inspect_handle(client, valid_h)
                .map_err(|e| format!("{e:?}"))?;
            let before_nt = ipc
                .inspect_handle(client, nontransferable_h)
                .map_err(|e| format!("{e:?}"))?;

            let send_err = ipc.channel_send_one_way(
                None,
                c_ep,
                b"must-not-deliver",
                &[
                    HandleTransferItem {
                        handle: valid_h,
                        requested_rights: Rights::READ,
                    },
                    HandleTransferItem {
                        handle: nontransferable_h,
                        requested_rights: Rights::READ,
                    },
                ],
                &mut alloc,
            );
            if send_err != Err(ChannelError::HandleNotTransferable) {
                return Err(format!("expected HandleNotTransferable, got {send_err:?}"));
            }
            // BOTH handles must remain completely intact at original generations, and NO payload delivered!
            let after_valid = ipc
                .inspect_handle(client, valid_h)
                .map_err(|e| format!("{e:?}"))?;
            let after_nt = ipc
                .inspect_handle(client, nontransferable_h)
                .map_err(|e| format!("{e:?}"))?;
            let recv_empty = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if after_valid != before_valid || after_nt != before_nt || recv_empty.is_some() {
                return Err("failed atomic rollback on nontransferable handle".into());
            }

            // Passing control: attenuated valid transfer via SendPermit succeeds; one-way cannot be adopted!
            let permit = ipc
                .reserve_send_permit(c_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let seq = ipc
                .channel_send_one_way(
                    Some(permit),
                    c_ep,
                    b"ok-payload",
                    &[HandleTransferItem {
                        handle: valid_h,
                        requested_rights: Rights::READ,
                    }],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if ipc.inspect_handle(client, valid_h) != Err(ChannelError::StaleHandle) {
                return Err("sender handle still live after move".into());
            }
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("expected delivered message")?;
            if msg.payload.as_slice() != b"ok-payload" || msg.handles.len() != 1 {
                return Err("delivered message mismatch".into());
            }
            let rx_slot = ipc
                .inspect_handle(server, msg.handles.as_slice()[0])
                .map_err(|e| format!("{e:?}"))?;
            if rx_slot.rights != Rights::READ {
                return Err("transferred handle rights not attenuated".into());
            }
            if ipc.adopt_received_message(server, &msg, &mut alloc)
                != Err(ChannelError::OneWayCannotAdopt)
            {
                return Err("one-way message unexpectedly allowed adoption".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-s2ye\",\"case\":\"{case_id}\",\"seq\":{seq},\"atomic_rollback\":true,\"one_way_adopt_refused\":true}}"
            );
            Ok(())
        }
        "fos-wwtn-peer-close-single-result-and-late-token-rejected" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 6, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(
                        1,
                        2,
                        0,
                        10,
                        2,
                        100,
                        1000,
                        Some(default_dispatcher(1, 0xB000, 50)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let helper = ipc
                .spawn_thread(
                    thread_cfg(
                        2,
                        2,
                        1,
                        10,
                        2,
                        100,
                        1000,
                        Some(default_dispatcher(2, 0xB100, 50)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, SCENARIO_CHANNEL_MAX_BYTES, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Scenario A: Peer closes before reply commit -> single PEER_CLOSED result, late token fails!
            let (call_id, _) = ipc
                .channel_call(c_ep, b"req1", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req1")?;
            let tok = msg.reply_token.ok_or("missing reply token")?;
            let settled = ipc
                .close_endpoint(s_ep, false)
                .map_err(|e| format!("{e:?}"))?;
            if settled != 1
                || ipc.call_terminal(call_id).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::PeerClosed)
                || ipc
                    .call_decision_count(call_id)
                    .map_err(|e| format!("{e:?}"))?
                    != 1
            {
                return Err("expected single PeerClosed decision".into());
            }
            let late = ipc.channel_reply(server, tok, b"late", &[], &mut alloc);
            if late != Err(ChannelError::StaleToken) {
                return Err(format!("expected StaleToken on late reply, got {late:?}"));
            }
            // Dropping a retired token is NOT a leak!
            let leaked_retired = ipc
                .drop_reply_token(server, tok, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if leaked_retired || !ipc.leaks().is_empty() {
                return Err("retired token drop falsely recorded as leak".into());
            }

            // Scenario B: Call-only timeout AFTER adoption & reply token transfer leaves 0 guests,
            // stops caller charges, and rejects transferred late reply with StaleToken!
            let (c_ep2, s_ep2) = ipc
                .create_channel(client, server, 8, SCENARIO_CHANNEL_MAX_BYTES, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server, ReceiveScope::Endpoint(s_ep2))
                .map_err(|e| format!("{e:?}"))?;
            let (call2, path2) = ipc
                .channel_call(c_ep2, b"req2", &[], 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act2 = match path2 {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected DirectSwitch, got {other:?}")),
            };
            let msg2 = ipc
                .channel_receive(s_ep2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req2")?;
            let tok2 = msg2.reply_token.ok_or("missing tok2")?;
            let xfer_tok = ipc
                .transfer_reply_token(server, helper, tok2)
                .map_err(|e| format!("{e:?}"))?;
            // Charge donor before timeout succeeds!
            let payer = ipc
                .charge_work(server, 4, 40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if payer != client || ipc.region_guest_count(1) != 1 {
                return Err("expected active adopted guest charging client".into());
            }
            // Call-only timeout while BOTH regions stay open!
            let timed_out = ipc.advance_clock(100);
            if timed_out != 1
                || ipc.call_terminal(call2).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || ipc.region_guest_count(1) != 0
            {
                return Err("call-only timeout did not fence guest & settle TimedOut".into());
            }
            // Transferred token late reply, fenced channel_receive, & post-timeout charge MUST fail!
            let xfer_late = ipc.channel_reply(helper, xfer_tok, b"late2", &[], &mut alloc);
            let post_charge = ipc.charge_work(server, 1, 10, &mut alloc);
            let fenced_recv = ipc.channel_receive(s_ep2, &mut alloc);
            let closed_recv = ipc.channel_receive(s_ep, &mut alloc);
            if xfer_late != Err(ChannelError::StaleToken)
                || post_charge != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || !matches!(
                    fenced_recv,
                    Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                )
                || !matches!(closed_recv, Err(ChannelError::PeerClosed))
            {
                return Err(format!(
                    "expected StaleToken & fenced post-charge/recv/closed: late={xfer_late:?} charge={post_charge:?} fenced_recv={fenced_recv:?} closed_recv={closed_recv:?}"
                ));
            }
            // Stale pre-fence `act2` MUST be rejected by `cx_exit_finish`; live tombstone ID finishes cleanly!
            if ipc.cx_exit_finish(server, act2) != Err(ChannelError::ActivationFenced) {
                return Err("cx_exit_finish accepted stale pre-fence activation".into());
            }
            let tomb2 = ipc
                .current_activation(server)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing live tombstone on server stack")?;
            let _ = ipc
                .cx_exit_finish(server, tomb2)
                .map_err(|e| format!("{e:?}"))?;
            // Double finish MUST be rejected!
            if ipc.cx_exit_finish(server, tomb2) != Err(ChannelError::ActivationFenced) {
                return Err("double cx_exit_finish was not rejected".into());
            }

            // Scenario C: Call-only timeout BEFORE adoption (while queued, both regions open):
            // later receive + adopt and late reply MUST fail with StaleToken, 0 guests!
            let (call3, _) = ipc
                .channel_call(c_ep2, b"req3-pre-adopt", &[], 150, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let timed_out_pre = ipc.advance_clock(150);
            let msg3 = ipc
                .channel_receive(s_ep2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req3")?;
            let adopt_after_to = ipc.adopt_received_message(server, &msg3, &mut alloc);
            let reply_after_to = ipc.channel_reply(
                server,
                msg3.reply_token.ok_or("tok3")?,
                b"late3",
                &[],
                &mut alloc,
            );
            if timed_out_pre != 1
                || ipc.call_terminal(call3).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || adopt_after_to != Err(ChannelError::StaleToken)
                || reply_after_to != Err(ChannelError::StaleToken)
                || ipc.region_guest_count(1) != 0
            {
                return Err("pre-adoption timeout did not fence adoption & late reply".into());
            }

            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-wwtn\",\"case\":\"{case_id}\",\"peer_closed_single_decision\":true,\"transferred_late_rejected\":true,\"post_timeout_guests\":0}}"
            );
            Ok(())
        }
        "fos-qf1j-incompatible-tag-declines-direct-switch-and-donor-charging" => {
            let mut ipc = IpcRuntime::new(1);
            // Same CPU (0), DIFFERENT security tags (10 vs 20)!
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 7, 200, 2000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server_diff_tag = ipc
                .spawn_thread(
                    thread_cfg(
                        1,
                        2,
                        0,
                        20,
                        2,
                        200,
                        2000,
                        Some(default_dispatcher(1, 0xC000, 50)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(
                    client,
                    server_diff_tag,
                    8,
                    SCENARIO_CHANNEL_MAX_BYTES,
                    8,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server_diff_tag, ReceiveScope::Endpoint(s_ep))
                .map_err(|e| format!("{e:?}"))?;

            let (call_id, path) = ipc
                .channel_call(c_ep, b"cross-tag", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if path
                != (DispatchPath::QueuedFallback {
                    caller: client,
                    reason: DirectSwitchDecline::IncompatibleSecurityTag,
                })
            {
                return Err(format!(
                    "expected QueuedFallback(IncompatibleSecurityTag), got {path:?}"
                ));
            }
            // Later explicit receive & adoption charges DONOR (client), NOT server!
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing queued msg")?;
            // Cross-thread adoption before server adopts MUST fail with InvalidThread!
            if ipc.adopt_received_message(client, &msg, &mut alloc)
                != Err(ChannelError::InvalidThread)
            {
                return Err("cross-thread adoption on queued call was not rejected".into());
            }
            let _act = ipc
                .adopt_received_message(server_diff_tag, &msg, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Double adoption of the same queued message MUST fail with ConcurrentActivationEntry!
            if ipc.adopt_received_message(server_diff_tag, &msg, &mut alloc)
                != Err(ChannelError::ConcurrentActivationEntry)
            {
                return Err("double adoption on queued call was not rejected".into());
            }
            let payer = ipc
                .charge_work(server_diff_tag, 12, 120, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let client_b = ipc.thread_budget(client).map_err(|e| format!("{e:?}"))?;
            let server_b = ipc
                .thread_budget(server_diff_tag)
                .map_err(|e| format!("{e:?}"))?;
            if payer != client || client_b != (188, 1880) || server_b != (200, 2000) {
                return Err(format!(
                    "donor charging mismatch: payer={payer:?} client={client_b:?} server={server_b:?}"
                ));
            }
            let rtok = msg.reply_token.ok_or("missing reply token")?;
            ipc.channel_reply(server_diff_tag, rtok, b"done", &[], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = call_id;

            // Matching security tag + bound port + consecutive `channel_reply_and_receive` loop -> 100% DirectSwitch (`PL-ipc`)!
            let server_same_tag = ipc
                .spawn_thread(
                    thread_cfg(
                        2,
                        3,
                        0,
                        10,
                        2,
                        200,
                        2000,
                        Some(default_dispatcher(2, 0xC100, 50)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_fast, s_fast) = ipc
                .create_channel(
                    client,
                    server_same_tag,
                    8,
                    SCENARIO_CHANNEL_MAX_BYTES,
                    8,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let port = PortKey(77);
            ipc.bind_endpoint_to_port(s_fast, port)
                .map_err(|e| format!("{e:?}"))?;
            // Bare port_wait MUST decline direct switch!
            ipc.park_receive(server_same_tag, ReceiveScope::BarePortWait(port))
                .map_err(|e| format!("{e:?}"))?;
            let (_cb, bare_path) = ipc
                .channel_call(c_fast, b"bare", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if bare_path
                != (DispatchPath::QueuedFallback {
                    caller: client,
                    reason: DirectSwitchDecline::BarePortWaitOnly,
                })
            {
                return Err(format!("expected BarePortWaitOnly, got {bare_path:?}"));
            }
            let bare_msg = ipc
                .channel_receive(s_fast, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing bare msg")?;
            ipc.channel_reply(
                server_same_tag,
                bare_msg.reply_token.ok_or("tok")?,
                b"ok",
                &[],
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // PL-ipc: 32 consecutive calls via `channel_reply_and_receive` on bound port = 100% DirectSwitch!
            let pl = ipc
                .run_pl_ipc_direct_switch_loop(
                    c_fast,
                    s_fast,
                    server_same_tag,
                    ReceiveScope::Port(port),
                    32,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if pl.calls_completed != 32 || pl.direct_switches != 32 || pl.queued_fallbacks != 0 {
                return Err(format!("PL-ipc missed direct switch path: {pl:?}"));
            }

            // DEC-53 shared ring upgrade: refused unless BOTH manifests name peer; once active, non-transferable!
            let bad_req = SharedRingUpgradeRequest {
                schema_hash: 0x5151,
                max_messages: 64,
                max_bytes: SCENARIO_CHANNEL_MAX_BYTES as u32,
                pairing_nonce: 9001,
                mode: SharedRingMode::Ordinary,
                peer_named_in_manifest: false,
                admitted_explicit_multi_level: false,
            };
            if ipc.ring_channel_upgrade(c_fast, bad_req) != Err(ChannelError::ManifestPeerDenied) {
                return Err("shared ring allowed unnamed peer".into());
            }
            let ok_req = SharedRingUpgradeRequest {
                peer_named_in_manifest: true,
                ..bad_req
            };
            let first = ipc
                .ring_channel_upgrade(c_fast, ok_req)
                .map_err(|e| format!("{e:?}"))?;
            let second = ipc
                .ring_channel_upgrade(s_fast, ok_req)
                .map_err(|e| format!("{e:?}"))?;
            if first
                || !second
                || ipc.transfer_endpoint(c_fast) != Err(ChannelError::SharedRingNonTransferable)
                || ipc.ring_channel_upgrade(c_fast, ok_req)
                    != Err(ChannelError::UpgradeParameterMismatch)
            {
                return Err("DEC-53 shared ring handshake/non-transferable rule failed".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qf1j\",\"case\":\"{case_id}\",\"incompatible_tag_declined\":true,\"donor_charged\":true,\"pl_ipc_direct_switches\":{},\"pl_ipc_pct\":{},\"dec53_enforced\":true}}",
                pl.direct_switches, pl.direct_switch_pct
            );
            Ok(())
        }
        "fos-hh7k-suspend-cancel-resume-refused-no-home-fallback" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 6, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(
                        1,
                        2,
                        0,
                        10,
                        2,
                        100,
                        1000,
                        Some(default_dispatcher(1, 0xD000, 20)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ipc.register_private_release_key(server, 0xCAFE_1234, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, SCENARIO_CHANNEL_MAX_BYTES, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server, ReceiveScope::Endpoint(s_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (call_id, path) = ipc
                .channel_call(c_ep, b"async-poll", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act = match path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected DirectSwitch, got {other:?}")),
            };
            // Suspension inside unregistered critical section MUST be refused!
            ipc.set_critical_section(act, true)
                .map_err(|e| format!("{e:?}"))?;
            if ipc.cx_exit_suspend(server, act) != Err(ChannelError::SuspensionInCriticalSection) {
                return Err("allowed suspension inside critical section".into());
            }
            ipc.set_critical_section(act, false)
                .map_err(|e| format!("{e:?}"))?;
            // Clean suspend -> 0 active guests while parked!
            let _cont = ipc
                .cx_exit_suspend(server, act)
                .map_err(|e| format!("{e:?}"))?;
            if ipc.region_guest_count(1) != 0 {
                return Err("suspended activation still counted as guest".into());
            }
            // Cancel caller while server activation is parked!
            let won = ipc
                .cancel_call(call_id, CancelKind::User)
                .map_err(|e| format!("{e:?}"))?;
            if !won {
                return Err("cancel did not win pending call".into());
            }
            // Worker tries to resume stale activation -> MUST fail with ActivationFenced, NOT fall back to home privileges!
            if ipc.cx_enter_activation(server, act, &mut alloc)
                != Err(ChannelError::ActivationFenced)
            {
                return Err("stale activation resume was not refused".into());
            }
            // Route cleanup strictly through fenced tombstone continuation!
            let (tomb_id, fenced_cont) = ipc
                .enter_fenced_cleanup(server, act.index, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if fenced_cont != 0xD000 {
                return Err("wrong fenced continuation".into());
            }
            // Under tombstone: ordinary send & donor charge are DENIED; registered private mutex release SUCCEEDS on server grace!
            let send_under_tomb = ipc.channel_send_one_way(None, s_ep, b"escape", &[], &mut alloc);
            let charge_under_tomb = ipc.charge_work(server, 1, 10, &mut alloc);
            if send_under_tomb != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || charge_under_tomb != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err(format!(
                    "tombstone leaked ordinary ops: send={send_under_tomb:?} charge={charge_under_tomb:?}"
                ));
            }
            // Unregistered release key AND stale pre-fence `act` refused; registered private mutex key with live `tomb_id` succeeds!
            if ipc.tombstone_private_release(server, tomb_id, 0xBAD, 5)
                != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || ipc.tombstone_private_release(server, act, 0xCAFE_1234, 5)
                    != Err(ChannelError::ActivationFenced)
            {
                return Err("unregistered release key or stale tombstone gen allowed".into());
            }
            ipc.tombstone_private_release(server, tomb_id, 0xCAFE_1234, 5)
                .map_err(|e| format!("{e:?}"))?;
            let sup_cont = ipc
                .cx_exit_finish(server, tomb_id)
                .map_err(|e| format!("{e:?}"))?;
            if sup_cont != 0xD000 || ipc.region_guest_count(1) != 0 {
                return Err(
                    "fenced finish did not return cleanly to supervisor continuation".into(),
                );
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-hh7k\",\"case\":\"{case_id}\",\"stale_resume_refused\":true,\"tombstone_send_denied\":true,\"private_release_ok\":true,\"supervisor_cont\":{sup_cont}}}"
            );
            Ok(())
        }
        "fos-bvo4-nested-outer-timeout-fences-inner-and-sibling-isolated" => {
            let mut ipc = IpcRuntime::new(1);
            let client_a = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 8, 500, 5000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server_b = ipc
                .spawn_thread(
                    thread_cfg(
                        1,
                        2,
                        0,
                        10,
                        3,
                        500,
                        5000,
                        Some(default_dispatcher(1, 0xE000, 30)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let server_c = ipc
                .spawn_thread(
                    thread_cfg(
                        2,
                        3,
                        0,
                        10,
                        2,
                        500,
                        5000,
                        Some(default_dispatcher(2, 0xE100, 30)),
                    ),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let sibling_d = ipc
                .spawn_thread(thread_cfg(3, 4, 0, 10, 5, 500, 5000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let (a_ep, b_ep) = ipc
                .create_channel(
                    client_a,
                    server_b,
                    8,
                    SCENARIO_CHANNEL_MAX_BYTES,
                    8,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (b_to_c, c_ep) = ipc
                .create_channel(
                    server_b,
                    server_c,
                    8,
                    SCENARIO_CHANNEL_MAX_BYTES,
                    8,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (d_ep, b_from_d) = ipc
                .create_channel(
                    sibling_d,
                    server_b,
                    8,
                    SCENARIO_CHANNEL_MAX_BYTES,
                    8,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // Nested adoption chain: A -> B (deadline=200) -> C (deadline=900)!
            ipc.park_receive(server_b, ReceiveScope::Endpoint(b_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (outer_call, outer_path) = ipc
                .channel_call(a_ep, b"outer", &[], 200, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act_b = match outer_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected outer DirectSwitch, got {other:?}")),
            };
            let _msg_b = ipc
                .channel_receive(b_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing outer msg")?;

            ipc.park_receive(server_c, ReceiveScope::Endpoint(c_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (inner_call, inner_path) = ipc
                .channel_call(b_to_c, b"inner", &[], 900, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act_c = match inner_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected inner DirectSwitch, got {other:?}")),
            };
            let msg_c = ipc
                .channel_receive(c_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing inner msg")?;
            let inner_tok = msg_c.reply_token.ok_or("missing inner token")?;

            // Nested work on C charges ROOT donor A along the adoption chain!
            let root_payer = ipc
                .charge_work(server_c, 7, 70, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if root_payer != client_a
                || ipc.region_guest_count(1) != 1
                || ipc.region_guest_count(2) != 1
            {
                return Err(
                    "nested chain did not attribute to root donor A / count both guests".into(),
                );
            }

            // Outer call times out at t=200 -> fences BOTH act_b AND act_c, removes each guest ONCE,
            // settles inner_call with ParentCancelled, and stops ALL donor charges!
            let expired = ipc.advance_clock(200);
            if expired != 1
                || ipc
                    .call_terminal(outer_call)
                    .map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || ipc
                    .call_terminal(inner_call)
                    .map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::Cancelled(CancelKind::ParentCancelled))
                || ipc.region_guest_count(1) != 0
                || ipc.region_guest_count(2) != 0
            {
                return Err(
                    "outer timeout did not transitively fence inner activation & zero both guests"
                        .into(),
                );
            }
            // Late inner reply and late charges MUST fail closed!
            if ipc.channel_reply(server_c, inner_tok, b"late-inner", &[], &mut alloc)
                != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || ipc.charge_work(server_c, 1, 10, &mut alloc)
                    != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || ipc.charge_work(server_b, 1, 10, &mut alloc)
                    != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err("nested tombstone failed to fence late reply/charges".into());
            }
            if ipc.cx_exit_finish(server_c, act_c) != Err(ChannelError::ActivationFenced)
                || ipc.cx_exit_finish(server_b, act_b) != Err(ChannelError::ActivationFenced)
            {
                return Err("stale pre-fence nested activation accepted by cx_exit_finish".into());
            }
            let tomb_c = ipc
                .current_activation(server_c)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing server_c tombstone")?;
            let tomb_b = ipc
                .current_activation(server_b)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing server_b tombstone")?;
            let _ = ipc
                .cx_exit_finish(server_c, tomb_c)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ipc
                .cx_exit_finish(server_b, tomb_b)
                .map_err(|e| format!("{e:?}"))?;

            // Multiplexed sibling D survives 10 suspensions + 100 zero-grace cancels on A with 0 collateral restarts!
            ipc.park_receive(server_b, ReceiveScope::Endpoint(b_from_d))
                .map_err(|e| format!("{e:?}"))?;
            let (sib_call, sib_path) = ipc
                .channel_call(d_ep, b"sibling-survives", &[], 5000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sib_act = match sib_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected sibling DirectSwitch, got {other:?}")),
            };
            let sib_msg = ipc
                .channel_receive(b_from_d, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing sibling msg")?;
            let sib_tok = sib_msg.reply_token.ok_or("missing sib tok")?;

            // Suspend sibling across 10 poll cycles while firing 100 zero-grace cancels from client A!
            let mut zero_grace_cancels = 0u32;
            for round in 0..10u32 {
                let _ = ipc
                    .cx_exit_suspend(server_b, sib_act)
                    .map_err(|e| format!("{e:?}"))?;
                for _ in 0..10 {
                    let (zc, _) = ipc
                        .channel_call(a_ep, b"cancel-me", &[], 5000, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?;
                    let zmsg = ipc
                        .channel_receive(b_ep, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?
                        .ok_or("missing zmsg")?;
                    let _zact = ipc
                        .adopt_received_message(server_b, &zmsg, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = ipc
                        .cancel_call(zc, CancelKind::User)
                        .map_err(|e| format!("{e:?}"))?;
                    let ztomb = ipc
                        .current_activation(server_b)
                        .map_err(|e| format!("{e:?}"))?
                        .ok_or("missing zero-grace tombstone")?;
                    let _ = ipc
                        .cx_exit_finish(server_b, ztomb)
                        .map_err(|e| format!("{e:?}"))?;
                    zero_grace_cancels += 1;
                }
                let _ = ipc
                    .cx_enter_activation(server_b, sib_act, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = round;
            }
            ipc.channel_reply(server_b, sib_tok, b"sibling-ok", &[], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            match ipc.call_terminal(sib_call).map_err(|e| format!("{e:?}"))? {
                Some(CallTerminal::Replied { payload, .. })
                    if payload.as_slice() == b"sibling-ok" => {}
                other => return Err(format!("sibling call did not complete cleanly: {other:?}")),
            }
            let restarts = ipc
                .thread_quarantined_restarts(server_b)
                .map_err(|e| format!("{e:?}"))?;
            if restarts != 0 || ipc.region_guest_count(1) != 0 || ipc.region_guest_count(4) != 0 {
                return Err("collateral restart or leaked guest during sibling stress".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-bvo4\",\"case\":\"{case_id}\",\"outer_fenced_inner\":true,\"zero_grace_cancels\":{zero_grace_cancels},\"sibling_completed\":true,\"collateral_restarts\":{restarts},\"activation_phase_finished\":{}}}",
                matches!(
                    ipc.activation_phase(sib_act),
                    Err(ChannelError::ActivationFenced) | Ok(ActivationPhase::Finished)
                )
            );
            Ok(())
        }
        other => Err(format!("unknown nuc07 case `{other}`")),
    }
}

fn default_ring_layout(page_size: u32) -> RingPageLayout {
    RingPageLayout {
        page_size,
        kernel_header_pfn: 0x100,
        cqe_ring_pfn: 0x101,
        user_index_pfn: 0x200,
        sqe_ring_pfn: 0x201,
    }
}

fn cmd_nuc08(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let lbl = LabelSet::new(1, 8, 0, 1);
    match case_id {
        "fos-3f4p-corrupt-proposed-head-and-page-separation" => {
            // Overlapping writable & authoritative pages MUST be rejected at construction!
            let bad_layout = RingPageLayout {
                page_size: PAGE_SIZE as u32,
                kernel_header_pfn: 0x100,
                cqe_ring_pfn: 0x101,
                user_index_pfn: 0x101, // aliases CQE page!
                sqe_ring_pfn: 0x201,
            };
            if CompletionRing::try_new(bad_layout, 8, 8, 1, 10, 1, 0, &mut alloc).is_ok() {
                return Err("overlapping authoritative/user page was not rejected".into());
            }

            // Initialize near u32::MAX to also prove wraparound modular index safety!
            let base = u32::MAX - 2;
            let mut ring = CompletionRing::try_new(
                default_ring_layout(16384),
                8,
                8,
                1,
                10,
                1,
                base,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Writable registered buffer aliasing kernel header/CQE page MUST be rejected!
            if ring.register_buffer(0x100, SCENARIO_BUF_BYTES, true, &mut alloc)
                != Err(RingError::WritableAliasToAuthoritativePage)
                || ring.transfer_ring() != Err(RingError::RingNonTransferable)
            {
                return Err("writable alias or transfer guard failed".into());
            }

            // Publish 3 NOPs across u32::MAX wraparound!
            let _ = ring
                .user_publish_sqe(Sqe::nop(11, 0))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(22, 0))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(33, 0))
                .map_err(|e| format!("{e:?}"))?;
            let enter = ring
                .ring_enter(
                    10,
                    1,
                    1,
                    Rights::READ.union(Rights::WRITE),
                    lbl,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if enter.admitted != 3 || ring.unread_cqes() != 3 || ring.free_cqe_slots() != 5 {
                return Err(format!("unexpected enter state: {enter:?}"));
            }

            // Corrupt proposed `cq_head` BEYOND `cq_tail`!
            let free_before = ring.free_cqe_slots();
            let khead_before = ring.kernel_cq_head();
            ring.user_index.cq_head.value = ring.header().cq_tail.wrapping_add(2);
            let corrupt_res = ring.reconcile_user_cq_head();
            if corrupt_res != Err(RingError::CorruptProposedCqHead)
                || ring.kernel_cq_head() != khead_before
                || ring.free_cqe_slots() != free_before
                || ring.unread_cqes() != 3
                || ring.peek_unread_cqe(0).map(|c| c.user_data) != Some(11)
                || ring.peek_unread_cqe(2).map(|c| c.user_data) != Some(33)
            {
                return Err(format!(
                    "corrupt cq_head inflated capacity or lost CQEs: {corrupt_res:?}"
                ));
            }

            // Restore valid advance of 2 -> consumes 2 CQEs cleanly across u32 wrap!
            ring.user_index.cq_head.value = khead_before.wrapping_add(2);
            let adv = ring
                .reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            if adv != 2
                || ring.unread_cqes() != 1
                || ring.peek_unread_cqe(0).map(|c| c.user_data) != Some(33)
            {
                return Err("valid cq_head advance failed across wrap".into());
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-3f4p\",\"case\":\"{case_id}\",\"corrupt_head_rejected\":true,\"capacity_preserved\":true,\"wrap_base\":{base}}}"
            );
            Ok(())
        }
        "fos-ks0q-wrapped-link-chain-ring-full-no-prefix" => {
            // SQ cap=4, CQ cap=4, start at seq=3 so a 3-op LINK chain wraps slots 3 -> 0 -> 1!
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                4,
                4,
                1,
                10,
                1,
                3,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Occupy 2 CQE slots with 2 unread NOPs so only 2 terminal CQE slots remain free!
            let _ = ring
                .user_publish_sqe(Sqe::nop(1, 0))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(2, 0))
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ring.free_cqe_slots() != 2 {
                return Err(format!(
                    "expected 2 free CQE slots, got {}",
                    ring.free_cqe_slots()
                ));
            }
            // Now publish a 3-op wrapped LINK chain (needs 3 terminal slots, 1 missing!).
            let head_before = ring.header().sq_head;
            let emitted_before = ring.total_cqes_emitted();
            let _ = ring
                .user_publish_sqe(Sqe::nop(100, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(101, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(102, 0))
                .map_err(|e| format!("{e:?}"))?;

            let res = ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc);
            if res != Err(RingError::RingFull)
                || ring.header().sq_head != head_before
                || ring.total_cqes_emitted() != emitted_before
                || ring.reserved_terminal_cqes() != 0
            {
                return Err(format!(
                    "expected atomic RingFull with zero prefix consumed: res={res:?}"
                ));
            }
            // Advance user cq_head by 1 -> now 3 free CQE slots -> ENTIRE 3-op wrapped LINK chain succeeds!
            ring.user_index.cq_head.value = ring.kernel_cq_head().wrapping_add(1);
            let ok = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ok.admitted != 3 || ok.stopped_by_ring_full {
                return Err(format!("expected full 3-op wrapped chain commit: {ok:?}"));
            }
            // Verify zero RING_FULL CQEs anywhere & split-batch behavior!
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            // Fill 1 unread CQE + leave 3 free; publish 1 standalone + 3-op LINK (total 4 > 3) -> split batch!
            let _ = ring
                .user_publish_sqe(Sqe::nop(200, 0))
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(201, 0))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(202, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(203, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(204, 0))
                .map_err(|e| format!("{e:?}"))?;
            let split = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if split.admitted != 1 || !split.stopped_by_ring_full {
                return Err(format!(
                    "expected split batch admitting 1 then stopping: {split:?}"
                ));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ks0q\",\"case\":\"{case_id}\",\"ring_full_no_prefix\":true,\"wrapped_chain_committed\":true,\"split_batch_ok\":true}}"
            );
            Ok(())
        }
        "fos-hfgw-pre-consumption-cancel-and-stale-gen-refusal" => {
            let base = u32::MAX - 1;
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                7,
                10,
                1,
                base,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Publish SQE 0 (long timer -> stalled earlier op) and SQE 1 (unconsumed target to cancel!)
            // across u32 wrap!
            let seq0 = ring
                .user_publish_sqe(Sqe {
                    user_data: 500,
                    flags: 0,
                    op: SqeOp::TimerOneShot {
                        deadline_ns: 99_999,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let seq1 = ring
                .user_publish_sqe(Sqe {
                    user_data: 501,
                    flags: 0,
                    op: SqeOp::WaitTimed {
                        key: 42,
                        deadline_ns: 99_999,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            // Poller park check MUST see pending submissions (returns false -> zero lost wakes)!
            if ring.poller_try_park() {
                return Err("poller parked with unconsumed submissions".into());
            }
            // Reject FUTURE unpublished sequence!
            let future_seq = seq1.wrapping_add(1);
            let future = ring.cancel_position(7, future_seq, 0, &mut alloc);
            if future != Err(RingError::FutureSequenceRejected) {
                return Err("future sequence cancellation was not rejected".into());
            }
            // Pause immediately after publication: cancel unconsumed `seq1` BEFORE consumption!
            let accepted = ring
                .cancel_position(7, seq1, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if !accepted {
                return Err("pre-consumption cancel was not accepted".into());
            }
            // Now consume both SQEs: `seq0` dispatches & stalls; `seq1` dispatches NOTHING and emits 1 Cancelled CQE!
            let out = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let op0_dispatched = ring.op_dispatched(OpId(0)).map_err(|e| format!("{e:?}"))?;
            let op1_dispatched = ring.op_dispatched(OpId(1)).map_err(|e| format!("{e:?}"))?;
            let cqe1 = ring.peek_unread_cqe(0).ok_or("missing pre-cancel CQE")?;
            if out.admitted != 2
                || out.pre_cancelled != 1
                || !op0_dispatched
                || op1_dispatched
                || cqe1.user_data != 501
                || cqe1.status != CqeStatus::Cancelled
            {
                return Err(format!(
                    "pre-consumption cancel mismatch: out={out:?} d0={op0_dispatched} d1={op1_dispatched} cqe={cqe1:?}"
                ));
            }
            // Stalled earlier op `seq0` did NOT block `seq1`! Now close & recreate ring at gen=8:
            // old ring_generation=7 MUST be rejected!
            let _ = ring
                .close_and_drain(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            let mut ring2 = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                8,
                10,
                1,
                seq0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let stale = ring2.cancel_position(7, seq0, 0, &mut alloc);
            if stale != Err(RingError::StaleRingGeneration) {
                return Err("stale ring generation cancel was not rejected".into());
            }
            // Regression: a self-targeting CancelBySeq SQE must complete once as InvalidOperand
            // rather than double-completing and aborting ring_enter mid-batch!
            let self_seq = ring2
                .user_publish_sqe(Sqe {
                    user_data: 600,
                    flags: 0,
                    op: SqeOp::CancelBySeq {
                        target_ring_gen: 8,
                        target_seq: seq0,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _nop_seq = ring2
                .user_publish_sqe(Sqe::nop(601, 0))
                .map_err(|e| format!("{e:?}"))?;
            let out2 = ring2
                .ring_enter(10, 1, 1, Rights::READ, lbl, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let c0 = ring2.peek_unread_cqe(0).ok_or("missing self-cancel CQE")?;
            let c1 = ring2.peek_unread_cqe(1).ok_or("missing trailing nop CQE")?;
            if self_seq != seq0
                || out2.admitted != 2
                || c0.user_data != 600
                || c0.status != CqeStatus::InvalidOperand
                || c1.user_data != 601
                || c1.status != CqeStatus::Ok
            {
                return Err(format!(
                    "self-targeting CancelBySeq regression failed: out={out2:?} c0={c0:?} c1={c1:?}"
                ));
            }
            ring2
                .verify_invariants(true)
                .map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-hfgw\",\"case\":\"{case_id}\",\"pre_cancelled\":{},\"dispatched_target\":{op1_dispatched},\"future_rejected\":{},\"stale_gen_rejected\":{},\"admitted\":{},\"future_error\":\"{:?}\",\"stale_error\":\"{:?}\",\"self_status\":\"{:?}\",\"trailing_status\":\"{:?}\"}}",
                out.pre_cancelled,
                future.is_err(),
                stale.is_err(),
                out.admitted,
                future.unwrap_err(),
                stale.unwrap_err(),
                c0.status,
                c1.status
            );
            Ok(())
        }
        "fos-71r7-stale-buf-gen-and-retired-credits-fenced" => {
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let (buf_slot, old_gen) = ring
                .register_buffer(0x400, SCENARIO_BUF_BYTES, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // O(1) range check rejects a giant writable buffer overlapping authoritative pages!
            if ring.register_buffer(0x1, u32::MAX, true, &mut alloc)
                != Err(RingError::WritableAliasToAuthoritativePage)
            {
                return Err("huge overlapping writable buffer was not rejected in O(1)".into());
            }
            // Linked chain referencing the same registered buffer twice MUST fail closed via CQE
            // without wedging the ring or double-claiming the buffer (`fos-9qmnm.1`)!
            let mut dup_ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let (dup_slot, dup_gen) = dup_ring
                .register_buffer(0x400, SCENARIO_BUF_BYTES, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = dup_ring
                .user_publish_sqe(Sqe {
                    user_data: 800,
                    flags: SQE_FLAG_LINK,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: dup_slot,
                        buf_gen: dup_gen,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = dup_ring
                .user_publish_sqe(Sqe {
                    user_data: 801,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: dup_slot,
                        buf_gen: dup_gen,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let dup_out = dup_ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if dup_out.admitted != 2
                || dup_ring
                    .buffer_slot(dup_slot)
                    .map_err(|e| format!("{e:?}"))?
                    .state
                    != RegBufState::InFlight(OpId(0))
            {
                return Err(format!(
                    "expected linked head to claim buffer while duplicate successor waits: {dup_out:?}"
                ));
            }
            // Complete OpId(0) Ok -> duplicate successor OpId(1) MUST receive FaultDenied(BufferInUseByReader)
            // without dispatching or re-claiming the buffer!
            dup_ring
                .complete_op(
                    OpId(0),
                    0,
                    CqeStatus::Ok,
                    u64::from(SCENARIO_BUF_BYTES),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let dup_c0 = dup_ring.peek_unread_cqe(0).ok_or("missing dup head CQE")?;
            let dup_c1 = dup_ring
                .peek_unread_cqe(1)
                .ok_or("missing dup successor CQE")?;
            if dup_c0.user_data != 800
                || dup_c0.status != CqeStatus::Ok
                || dup_c1.user_data != 801
                || dup_c1.status != CqeStatus::FaultDenied
                || dup_c1.error != Some(CqeError::BufferInUseByReader)
                || dup_ring
                    .op_dispatched(OpId(1))
                    .map_err(|e| format!("{e:?}"))?
            {
                return Err(format!(
                    "duplicate buf_slot in LINK chain was not rejected via CQE: c0={dup_c0:?} c1={dup_c1:?}"
                ));
            }
            dup_ring
                .verify_invariants(true)
                .map_err(|e| format!("{e:?}"))?;
            // Submit a registered-buffer read + a multishot timer!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 700,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot,
                        buf_gen: old_gen,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 701,
                    flags: 0,
                    op: SqeOp::TimerMultishot {
                        interval_ns: 10,
                        initial_credits: 1,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Deliver buffer to reader (bumps generation old_gen=1 -> new_gen=2!).
            let reader_gen = ring
                .deliver_buffer_to_reader(buf_slot)
                .map_err(|e| format!("{e:?}"))?;
            if reader_gen <= old_gen {
                return Err("deliver_buffer_to_reader did not advance generation".into());
            }
            // Attempt to return buffer with OLD generation -> MUST fail WITHOUT freeing reader's buffer!
            if ring.return_buffer_from_reader(buf_slot, old_gen)
                != Err(RingError::StaleBufferGeneration)
            {
                return Err("stale buffer return was not rejected".into());
            }
            let slot_now = ring.buffer_slot(buf_slot).map_err(|e| format!("{e:?}"))?;
            if slot_now.state != RegBufState::DeliveredToReader || slot_now.generation != reader_gen
            {
                return Err("stale return corrupted reader's live buffer".into());
            }
            // Attempt to reuse delivered buffer in a new SQE -> MUST be consumed with a FaultDenied
            // CQE (`BufferInUseByReader`) without wedging the ring or disturbing the reader!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 702,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot,
                        buf_gen: reader_gen,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let busy_out = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let busy_cqe = ring
                .peek_unread_cqe(0)
                .ok_or("missing delivered-buffer reuse error CQE")?;
            if busy_out.admitted != 1
                || busy_cqe.user_data != 702
                || busy_cqe.status != CqeStatus::FaultDenied
                || busy_cqe.error != Some(CqeError::BufferInUseByReader)
            {
                return Err(format!(
                    "reuse of delivered buffer was not rejected with error CQE: out={busy_out:?} cqe={busy_cqe:?}"
                ));
            }

            // Live multishot op MUST reject ADD_CREDITS with a stale/wrong op generation!
            let op1_gen = ring.op_generation(OpId(1)).map_err(|e| format!("{e:?}"))?;
            if ring.add_credits(OpId(1), op1_gen + 1, 5) != Err(RingError::StaleOperation)
                || ring.add_credits(OpId(1), 0, 5) != Err(RingError::StaleOperation)
                || ring
                    .op_credits_remaining(OpId(1))
                    .map_err(|e| format!("{e:?}"))?
                    != 1
            {
                return Err("stale op generation on live multishot was not rejected".into());
            }

            // Retire multishot op 1, then try ADD_CREDITS on the retired op -> MUST fail!
            ring.complete_op(OpId(1), 0, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ring.add_credits(OpId(1), op1_gen, 5) != Err(RingError::StaleOperation) {
                return Err("add_credits on retired op was not rejected".into());
            }
            // Valid reader return frees buffer AND MUST advance buffer generation!
            ring.return_buffer_from_reader(buf_slot, reader_gen)
                .map_err(|e| format!("{e:?}"))?;
            let post_return_slot = ring.buffer_slot(buf_slot).map_err(|e| format!("{e:?}"))?;
            if post_return_slot.state != RegBufState::Free
                || post_return_slot.generation <= reader_gen
            {
                return Err("return_buffer_from_reader did not advance generation".into());
            }
            // Re-submitting with stale `reader_gen` MUST fail via CQE (`StaleBufferGeneration`)!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 703,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot,
                        buf_gen: reader_gen,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let stale_cqe = ring
                .peek_unread_cqe(ring.unread_cqes().saturating_sub(1))
                .ok_or("missing stale-gen error CQE")?;
            if stale_cqe.user_data != 703
                || stale_cqe.status != CqeStatus::InvalidOperand
                || stale_cqe.error != Some(CqeError::StaleBufferGeneration)
            {
                return Err(format!(
                    "stale buffer gen after return was not rejected: {stale_cqe:?}"
                ));
            }
            ring.complete_op(
                OpId(0),
                0,
                CqeStatus::Ok,
                u64::from(SCENARIO_BUF_BYTES),
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-71r7\",\"case\":\"{case_id}\",\"stale_buf_rejected\":true,\"reader_preserved\":true,\"retired_credits_rejected\":true}}"
            );
            Ok(())
        }
        "fos-r83j-revoked-delegation-and-mismatched-upgrade-nonce" => {
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Polling on non-private multi-client heap MUST fail!
            let bad_poll = PollingBinding {
                binding_gen: 1,
                activation_gen: 1,
                region: 2,
                max_rights: Rights::READ.union(Rights::WRITE),
                label_floor: lbl,
                private_pages_only: false,
                revoked: false,
            };
            if ring.enable_kernel_polling(bad_poll) != Err(RingError::PollingRequiresPrivatePages) {
                return Err("polling on non-private pages was not rejected".into());
            }
            let good_poll = PollingBinding {
                private_pages_only: true,
                ..bad_poll
            };
            ring.enable_kernel_polling(good_poll)
                .map_err(|e| format!("{e:?}"))?;

            // Register 2 delegated Cx slots; revoke slot 0!
            let slot_revoked = ring
                .register_delegated_slot(
                    DelegatedCxSlot {
                        channel_gen: 5,
                        slot_gen: 1,
                        region: 42,
                        rights: Rights::READ,
                        label: lbl,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let slot_live = ring
                .register_delegated_slot(
                    DelegatedCxSlot {
                        channel_gen: 5,
                        slot_gen: 1,
                        region: 77,
                        rights: Rights::READ,
                        label: lbl,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ring.revoke_delegated_slot(slot_revoked.slot_index)
                .map_err(|e| format!("{e:?}"))?;

            // Submit entry naming revoked delegation slot followed by a valid NOP -> revoked entry
            // MUST complete with FaultDenied(RevokedDelegationSlot) without borrowing poller rights
            // or wedging the ring, and the valid trailing NOP MUST complete Ok!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 800,
                    flags: SQE_FLAG_EXPLICIT_CX,
                    op: SqeOp::ChannelSend {
                        required_rights: Rights::READ,
                    },
                    explicit_cx: Some(slot_revoked),
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(801, 0))
                .map_err(|e| format!("{e:?}"))?;
            let poll_out = ring
                .poller_consume(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let rev_c0 = ring.peek_unread_cqe(0).ok_or("missing revoked slot CQE")?;
            let rev_c1 = ring.peek_unread_cqe(1).ok_or("missing trailing nop CQE")?;
            if poll_out.admitted != 2
                || rev_c0.user_data != 800
                || rev_c0.status != CqeStatus::FaultDenied
                || rev_c0.error != Some(CqeError::RevokedDelegationSlot)
                || ring.op_dispatched(OpId(0)).map_err(|e| format!("{e:?}"))?
                || rev_c1.user_data != 801
                || rev_c1.status != CqeStatus::Ok
            {
                return Err(format!(
                    "revoked delegation slot was not rejected cleanly via CQE: out={poll_out:?} c0={rev_c0:?} c1={rev_c1:?}"
                ));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;

            // Prove slot delegation on entry 0 NEVER leaks onto entry 1 in the same batch!
            let mut ring_batch = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                2,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            ring_batch
                .enable_kernel_polling(good_poll)
                .map_err(|e| format!("{e:?}"))?;
            let live_ref = ring_batch
                .register_delegated_slot(
                    DelegatedCxSlot {
                        channel_gen: 5,
                        slot_gen: 1,
                        region: 77,
                        rights: Rights::READ,
                        label: lbl,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = slot_live;
            let _ = ring_batch
                .user_publish_sqe(Sqe {
                    user_data: 810,
                    flags: SQE_FLAG_EXPLICIT_CX,
                    op: SqeOp::Nop,
                    explicit_cx: Some(live_ref),
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring_batch
                .user_publish_sqe(Sqe::nop(811, 0))
                .map_err(|e| format!("{e:?}"))?;
            ring_batch
                .poller_consume(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ring_batch
                .op_effective_region(OpId(0))
                .map_err(|e| format!("{e:?}"))?
                != 77
                || ring_batch
                    .op_effective_region(OpId(1))
                    .map_err(|e| format!("{e:?}"))?
                    != 2
            {
                return Err("delegated slot leaked across batch entries".into());
            }

            // DEC-53 shared ring upgrade: mismatched pairing nonce refuses upgrade without installing endpoints!
            let req_a = SharedRingUpgradeRequest {
                schema_hash: 0x1234,
                max_messages: 32,
                max_bytes: SCENARIO_CHANNEL_MAX_BYTES as u32,
                pairing_nonce: 111,
                mode: SharedRingMode::Ordinary,
                peer_named_in_manifest: true,
                admitted_explicit_multi_level: false,
            };
            let req_b_mismatch = SharedRingUpgradeRequest {
                pairing_nonce: 222,
                ..req_a
            };
            if ring.shared_ring_upgrade_step(req_a, lbl, lbl) != Ok(false)
                || ring.shared_ring_upgrade_step(req_b_mismatch, lbl, lbl)
                    != Err(RingError::UpgradeParameterMismatch)
                || ring.shared_ring_installed()
            {
                return Err("mismatched pairing nonce installed shared ring".into());
            }
            ring_batch
                .verify_invariants(true)
                .map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-r83j\",\"case\":\"{case_id}\",\"revoked_delegation_refused\":true,\"batch_isolation_ok\":true,\"mismatched_nonce_refused\":true}}"
            );
            Ok(())
        }
        "fos-mw0o-multishot-credit-exhaustion-saturation-cancel" => {
            // CQ cap=8! Submit 1 multishot timer (initial_credits=3), fire all 3 progress CQEs on CPUs 0,1,2,
            // stall owner (never advance cq_head!), saturate all remaining 4 ordinary CQE slots on CPU 3,
            // then cancel the credit-exhausted timer -> MUST emit 1 terminal Cancelled CQE into its reserved slot!
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 900,
                    flags: 0,
                    op: SqeOp::TimerMultishot {
                        interval_ns: 10,
                        initial_credits: 3,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Fire all 3 credits across CPUs 0, 1, 2 -> 3 ordered progress CQEs!
            let p1 = ring
                .emit_multishot_progress(OpId(0), 0, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p2 = ring
                .emit_multishot_progress(OpId(0), 1, 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p3 = ring
                .emit_multishot_progress(OpId(0), 2, 30, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // 4th progress MUST fail with NoCreditsRemaining!
            if (p1, p2, p3) != (1, 2, 3)
                || ring.emit_multishot_progress(OpId(0), 2, 40, &mut alloc)
                    != Err(RingError::NoCreditsRemaining)
            {
                return Err("multishot credit exhaustion check failed".into());
            }

            // Owner is STALLED (cq_head unchanged!). 3 unread progress + 1 reserved terminal = 4 used -> 4 free!
            // Fill ALL 4 remaining ordinary CQE slots with NOPs on CPU 3 -> 0 free slots left!
            for i in 0..4u64 {
                let _ = ring
                    .user_publish_sqe(Sqe::nop(910 + i, 0))
                    .map_err(|e| format!("{e:?}"))?;
            }
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ring.free_cqe_slots() != 0
                || ring.unread_cqes() != 7
                || ring.reserved_terminal_cqes() != 1
            {
                return Err(format!(
                    "ring not saturated as expected: free={} unread={} res={}",
                    ring.free_cqe_slots(),
                    ring.unread_cqes(),
                    ring.reserved_terminal_cqes()
                ));
            }
            // Extra ordinary SQE under saturation MUST return synchronous RingFull!
            let _ = ring
                .user_publish_sqe(Sqe::nop(999, 0))
                .map_err(|e| format!("{e:?}"))?;
            if ring.ring_enter(10, 1, 1, Rights::READ, lbl, 3, &mut alloc)
                != Err(RingError::RingFull)
            {
                return Err("expected synchronous RingFull under saturation".into());
            }

            // Now CANCEL the credit-exhausted multishot timer under 100% saturation!
            // Reserved terminal CQE slot guarantees delivery BEFORE region close!
            ring.complete_op(OpId(0), 3, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if ring.unread_cqes() != 8 || ring.reserved_terminal_cqes() != 0 {
                return Err("terminal CQE was not delivered into reserved slot".into());
            }
            // Check exact progress order (1, 2, 3) followed by 1 terminal Cancelled CQE directly from ring!
            let op0_cqes: Vec<_> = (0..ring.unread_cqes())
                .filter_map(|i| ring.peek_unread_cqe(i))
                .filter(|c| c.op_id == Some(OpId(0)))
                .collect();
            if op0_cqes.len() != 4
                || !op0_cqes[0].is_progress()
                || op0_cqes[0].progress_seq != 1
                || !op0_cqes[1].is_progress()
                || op0_cqes[1].progress_seq != 2
                || !op0_cqes[2].is_progress()
                || op0_cqes[2].progress_seq != 3
                || !op0_cqes[3].is_terminal()
                || op0_cqes[3].status != CqeStatus::Cancelled
            {
                return Err(format!("op0 CQE sequence wrong: {op0_cqes:?}"));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;

            // Also test BOTH timer-before-commit AND commit-before-timer race orders (exact-once)!
            let mut race_ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                4,
                4,
                2,
                10,
                1,
                u32::MAX - 1,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ = race_ring
                .user_publish_sqe(Sqe {
                    user_data: 1,
                    flags: 0,
                    op: SqeOp::WaitTimed {
                        key: 1,
                        deadline_ns: 50,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = race_ring
                .user_publish_sqe(Sqe {
                    user_data: 2,
                    flags: 0,
                    op: SqeOp::WaitTimed {
                        key: 2,
                        deadline_ns: 50,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            race_ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Order 1: commit wins before timer -> advance_clock must NOT emit second terminal!
            race_ring
                .complete_op(OpId(0), 0, CqeStatus::Ok, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Order 2: timer wins before commit -> late complete_op returns AlreadyCompleted!
            let expired = race_ring
                .advance_clock(50, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if expired != 1
                || race_ring.complete_op(OpId(1), 0, CqeStatus::Ok, 2, &mut alloc)
                    != Err(RingError::AlreadyCompleted)
                || ring_distance(0, u32::MAX) != 1
                || ring_slot(u32::MAX, 4) != 3
            {
                return Err("timer/commit race violated exact-once terminal".into());
            }
            race_ring
                .verify_invariants(true)
                .map_err(|e| format!("{e:?}"))?;

            // Regression: cancelling a waiting middle op in a LINK chain BEFORE head fails/closes
            // must NOT fail `advance_clock` or `close_and_drain` with `AlreadyCompleted`!
            let mut link_ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                3,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ = link_ring
                .user_publish_sqe(Sqe {
                    user_data: 10,
                    flags: SQE_FLAG_LINK,
                    op: SqeOp::WaitTimed {
                        key: 10,
                        deadline_ns: 100,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let seq_mid = link_ring
                .user_publish_sqe(Sqe {
                    user_data: 11,
                    flags: SQE_FLAG_LINK,
                    op: SqeOp::Nop,
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = link_ring
                .user_publish_sqe(Sqe::nop(12, 0))
                .map_err(|e| format!("{e:?}"))?;
            link_ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            link_ring
                .cancel_position(3, seq_mid, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let link_expired = link_ring
                .advance_clock(100, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if link_expired != 1 {
                return Err("linked chain with pre-cancelled tail failed advance_clock".into());
            }
            link_ring
                .verify_invariants(true)
                .map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mw0o\",\"case\":\"{case_id}\",\"progress_emitted\":3,\"terminal_under_saturation\":true,\"both_timer_commit_orders_ok\":true}}"
            );
            Ok(())
        }
        "fos-9qmnm-1-bad-entry-mid-batch-completes-neighbors" => {
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                16,
                16,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let (buf_slot, buf_gen) = ring
                .register_buffer(0x500, SCENARIO_BUF_BYTES, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let rev_ref = ring
                .register_delegated_slot(
                    DelegatedCxSlot {
                        channel_gen: 9,
                        slot_gen: 1,
                        region: 42,
                        rights: Rights::READ,
                        label: lbl,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ring.revoke_delegated_slot(rev_ref.slot_index)
                .map_err(|e| format!("{e:?}"))?;

            // Claim buf_slot with OpId(0) so it is busy (InFlight).
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 1000,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf { buf_slot, buf_gen },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Submit mixed batch: valid NOPs surrounding missing right, stale buf gen,
            // invalid buf slot, busy buf, and revoked delegation slot!
            let batch = [
                Sqe::nop(1, 0),
                Sqe {
                    user_data: 2,
                    flags: 0,
                    op: SqeOp::ChannelSend {
                        required_rights: Rights::WRITE,
                    },
                    explicit_cx: None,
                },
                Sqe::nop(3, 0),
                Sqe {
                    user_data: 4,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot,
                        buf_gen: buf_gen + 7,
                    },
                    explicit_cx: None,
                },
                Sqe::nop(5, 0),
                Sqe {
                    user_data: 6,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: 99,
                        buf_gen: 1,
                    },
                    explicit_cx: None,
                },
                Sqe::nop(7, 0),
                Sqe {
                    user_data: 8,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf { buf_slot, buf_gen },
                    explicit_cx: None,
                },
                Sqe::nop(9, 0),
                Sqe {
                    user_data: 10,
                    flags: SQE_FLAG_EXPLICIT_CX,
                    op: SqeOp::Nop,
                    explicit_cx: Some(rev_ref),
                },
                Sqe::nop(11, 0),
            ];
            for sqe in batch {
                let _ = ring.user_publish_sqe(sqe).map_err(|e| format!("{e:?}"))?;
            }
            let out = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if out.admitted != 11
                || ring.header().sq_head != ring.user_index.sq_tail.value
                || ring.unread_cqes() != 11
            {
                return Err(format!(
                    "mixed batch wedged or dropped entries: out={out:?} unread={}",
                    ring.unread_cqes()
                ));
            }
            let expected: [(u64, CqeStatus, Option<CqeError>); 11] = [
                (1, CqeStatus::Ok, None),
                (
                    2,
                    CqeStatus::FaultDenied,
                    Some(CqeError::RightsExceedBinding),
                ),
                (3, CqeStatus::Ok, None),
                (
                    4,
                    CqeStatus::InvalidOperand,
                    Some(CqeError::StaleBufferGeneration),
                ),
                (5, CqeStatus::Ok, None),
                (
                    6,
                    CqeStatus::InvalidOperand,
                    Some(CqeError::InvalidBufferSlot),
                ),
                (7, CqeStatus::Ok, None),
                (
                    8,
                    CqeStatus::FaultDenied,
                    Some(CqeError::BufferInUseByReader),
                ),
                (9, CqeStatus::Ok, None),
                (
                    10,
                    CqeStatus::FaultDenied,
                    Some(CqeError::RevokedDelegationSlot),
                ),
                (11, CqeStatus::Ok, None),
            ];
            for (idx, (ud, st, err)) in expected.into_iter().enumerate() {
                let cqe = ring
                    .peek_unread_cqe(idx)
                    .ok_or_else(|| format!("missing CQE at {idx}"))?;
                if cqe.user_data != ud || cqe.status != st || cqe.error != err {
                    return Err(format!(
                        "mismatch at idx={idx}: got={cqe:?} expected=({ud},{st:?},{err:?})"
                    ));
                }
            }
            // Drain CQEs, complete OpId(0), and verify a follow-up batch succeeds cleanly!
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            ring.complete_op(OpId(0), 0, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(12, 0))
                .map_err(|e| format!("{e:?}"))?;
            let followup = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if followup.admitted != 1 {
                return Err(format!("follow-up batch failed: {followup:?}"));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9qmnm.1\",\"case\":\"{case_id}\",\"mixed_batch_admitted\":11,\"bad_entries_errored\":5,\"valid_neighbors_ok\":6}}"
            );
            Ok(())
        }
        "fos-9qmnm-1-bad-entry-in-link-chain-and-incomplete-link" => {
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                16,
                16,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let (buf_slot, _buf_gen) = ring
                .register_buffer(0x600, SCENARIO_BUF_BYTES, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Chain A (3 ops): bad head (missing WRITE) -> tail 2 cancelled (LinkedExit), none dispatched!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 10,
                    flags: SQE_FLAG_LINK,
                    op: SqeOp::ChannelSend {
                        required_rights: Rights::WRITE,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(11, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(12, 0))
                .map_err(|e| format!("{e:?}"))?;

            // Chain B (3 ops): valid head -> bad middle (stale buf gen) -> tail cancelled (LinkedExit)!
            let _ = ring
                .user_publish_sqe(Sqe::nop(20, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 21,
                    flags: SQE_FLAG_LINK,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot,
                        buf_gen: 99,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(22, 0))
                .map_err(|e| format!("{e:?}"))?;

            // Chain C (2 ops): valid independent chain after both failing chains -> both Ok!
            let _ = ring
                .user_publish_sqe(Sqe::nop(30, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(31, 0))
                .map_err(|e| format!("{e:?}"))?;

            // Chain D (2 ops): incomplete trailing LINK chain -> both InvalidOperand(IncompleteLinkChain), none dispatched!
            let _ = ring
                .user_publish_sqe(Sqe::nop(40, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe::nop(41, SQE_FLAG_LINK))
                .map_err(|e| format!("{e:?}"))?;

            let out = ring
                .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if out.admitted != 10 || ring.unread_cqes() != 10 {
                return Err(format!(
                    "link chain batch unexpected count: out={out:?} unread={}",
                    ring.unread_cqes()
                ));
            }
            let expected: [(u64, CqeStatus, Option<CqeError>, bool); 10] = [
                (
                    10,
                    CqeStatus::FaultDenied,
                    Some(CqeError::RightsExceedBinding),
                    false,
                ),
                (11, CqeStatus::Cancelled, Some(CqeError::LinkedExit), false),
                (12, CqeStatus::Cancelled, Some(CqeError::LinkedExit), false),
                (20, CqeStatus::Ok, None, true),
                (
                    21,
                    CqeStatus::InvalidOperand,
                    Some(CqeError::StaleBufferGeneration),
                    false,
                ),
                (22, CqeStatus::Cancelled, Some(CqeError::LinkedExit), false),
                (30, CqeStatus::Ok, None, true),
                (31, CqeStatus::Ok, None, true),
                (
                    40,
                    CqeStatus::InvalidOperand,
                    Some(CqeError::IncompleteLinkChain),
                    false,
                ),
                (
                    41,
                    CqeStatus::InvalidOperand,
                    Some(CqeError::IncompleteLinkChain),
                    false,
                ),
            ];
            for (idx, (ud, st, err, expect_disp)) in expected.into_iter().enumerate() {
                let cqe = ring
                    .peek_unread_cqe(idx)
                    .ok_or_else(|| format!("missing link CQE at {idx}"))?;
                let op_id = cqe.op_id.ok_or("missing op_id")?;
                let disp = ring.op_dispatched(op_id).map_err(|e| format!("{e:?}"))?;
                if cqe.user_data != ud
                    || cqe.status != st
                    || cqe.error != err
                    || disp != expect_disp
                {
                    return Err(format!(
                        "link mismatch idx={idx}: cqe={cqe:?} disp={disp} expected=({ud},{st:?},{err:?},{expect_disp})"
                    ));
                }
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9qmnm.1\",\"case\":\"{case_id}\",\"chains_verified\":4,\"incomplete_link_rejected\":true}}"
            );
            Ok(())
        }
        "fos-9qmnm-1-ten-million-ops-constant-memory-oom-complete" => {
            const TOTAL_NOPS: u64 = 10_000_000;
            const BATCH: u64 = 32;
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                64,
                64,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let bytes_after_new = ring.allocated_bytes();
            let op_cap_before = ring.op_table_capacity();

            // Switch to an allocator that FAILS on the very first request!
            let mut failing_alloc = AllocBudget::fail_on(1);

            // Keep 1 live multishot timer pinned in slot 0 across ALL 10,000,000 NOPs!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 0xFFFF,
                    flags: 0,
                    op: SqeOp::TimerMultishot {
                        interval_ns: 100,
                        initial_credits: 2,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut failing_alloc)
                .map_err(|e| format!("{e:?}"))?;

            let mut done = 0u64;
            while done < TOTAL_NOPS {
                let n = (TOTAL_NOPS - done).min(BATCH);
                for k in 0..n {
                    let _ = ring
                        .user_publish_sqe(Sqe::nop(done + k, 0))
                        .map_err(|e| format!("{e:?}"))?;
                }
                let out = ring
                    .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut failing_alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if out.admitted != n as usize {
                    return Err(format!("short admit at done={done}: {out:?}"));
                }
                // Consume all CQEs so ring slots stay available.
                ring.user_index.cq_head.value = ring.header().cq_tail;
                let drained = ring
                    .reconcile_user_cq_head()
                    .map_err(|e| format!("{e:?}"))?;
                if drained != n as u32 {
                    return Err(format!("short drain at done={done}: {drained}"));
                }
                done += n;
            }

            // Emit 1 progress + 1 terminal completion on the live multishot under failing allocator!
            let p1 = ring
                .emit_multishot_progress(OpId(0), 1, 777, &mut failing_alloc)
                .map_err(|e| format!("{e:?}"))?;
            ring.complete_op(OpId(0), 2, CqeStatus::Cancelled, 0, &mut failing_alloc)
                .map_err(|e| format!("{e:?}"))?;
            let bytes_after_10m = ring.allocated_bytes();
            if p1 != 1
                || bytes_after_10m != bytes_after_new
                || ring.op_table_capacity() != op_cap_before
                || failing_alloc.allocations != 0
                || ring.total_ops_admitted() != TOTAL_NOPS + 1
                || ring.total_terminal_cqes() != TOTAL_NOPS + 1
                || ring.total_progress_cqes() != 1
            {
                return Err(format!(
                    "10M constant-memory/OOM invariant violated: bytes={bytes_after_new}->{bytes_after_10m} allocs={} ops={} term={}",
                    failing_alloc.allocations,
                    ring.total_ops_admitted(),
                    ring.total_terminal_cqes()
                ));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9qmnm.1\",\"case\":\"{case_id}\",\"ops_completed\":{TOTAL_NOPS},\"allocated_bytes_before\":{bytes_after_new},\"allocated_bytes_after\":{bytes_after_10m},\"heap_allocations_during_run\":0}}"
            );
            Ok(())
        }
        "fos-9qmnm-1-pilot-defects-stale-op-gen-and-buf-gen-advance" => {
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                4,
                4,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Defect 1: live multishot op MUST reject stale/wrong op generation (direct + SQE),
            // AND a reused op slot MUST advance its generation and reject the prior occupant's gen!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 1,
                    flags: 0,
                    op: SqeOp::TimerMultishot {
                        interval_ns: 10,
                        initial_credits: 1,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let gen0 = ring.op_generation(OpId(0)).map_err(|e| format!("{e:?}"))?;
            // Direct stale gen on live op -> refused!
            if ring.add_credits(OpId(0), gen0 + 1, 3) != Err(RingError::StaleOperation)
                || ring.add_credits(OpId(0), gen0.wrapping_sub(1), 3)
                    != Err(RingError::StaleOperation)
                || ring
                    .op_credits_remaining(OpId(0))
                    .map_err(|e| format!("{e:?}"))?
                    != 1
            {
                return Err("live multishot accepted stale op generation directly".into());
            }
            // SQE AddCredits with stale gen on live op -> InvalidOperand(StaleOperation), credits unchanged!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 2,
                    flags: 0,
                    op: SqeOp::AddCredits {
                        target_op_id: OpId(0),
                        target_op_gen: gen0 + 1,
                        delta: 4,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let bad_cred_cqe = ring
                .peek_unread_cqe(0)
                .ok_or("missing stale add_credits CQE")?;
            if bad_cred_cqe.status != CqeStatus::InvalidOperand
                || bad_cred_cqe.error != Some(CqeError::StaleOperation)
                || ring
                    .op_credits_remaining(OpId(0))
                    .map_err(|e| format!("{e:?}"))?
                    != 1
            {
                return Err(format!(
                    "SQE AddCredits accepted stale op gen: {bad_cred_cqe:?}"
                ));
            }
            // Retire OpId(0), drain CQEs, cycle 2 more NOPs so slot 0 is reused by a NEW multishot op!
            ring.complete_op(OpId(0), 0, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            for ud in [3u64, 4] {
                let _ = ring
                    .user_publish_sqe(Sqe::nop(ud, 0))
                    .map_err(|e| format!("{e:?}"))?;
            }
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            // Next op reuses slot 0 (OpId(4)): its generation MUST be > gen0, and gen0 MUST be rejected!
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 5,
                    flags: 0,
                    op: SqeOp::TimerMultishot {
                        interval_ns: 10,
                        initial_credits: 2,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let reused_id = OpId(4);
            let gen_reused = ring
                .op_generation(reused_id)
                .map_err(|e| format!("{e:?}"))?;
            if gen_reused <= gen0
                || ring.add_credits(reused_id, gen0, 3) != Err(RingError::StaleOperation)
                || ring.add_credits(reused_id, gen_reused, 3) != Ok(5)
            {
                return Err(format!(
                    "reused slot generation failed: gen0={gen0} gen_reused={gen_reused}"
                ));
            }
            ring.complete_op(reused_id, 0, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;

            // Defect 2: buffer generation MUST advance strictly on EVERY lifecycle transition:
            // register (g1) -> deliver (g2) -> return (g3) -> cancel in-flight (g4), and every prior
            // generation MUST be rejected!
            let (bslot, g1) = ring
                .register_buffer(0x700, SCENARIO_BUF_BYTES, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 50,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: bslot,
                        buf_gen: g1,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let g2 = ring
                .deliver_buffer_to_reader(bslot)
                .map_err(|e| format!("{e:?}"))?;
            if g2 <= g1
                || ring.return_buffer_from_reader(bslot, g1)
                    != Err(RingError::StaleBufferGeneration)
            {
                return Err(format!(
                    "deliver did not advance buffer gen: g1={g1} g2={g2}"
                ));
            }
            ring.return_buffer_from_reader(bslot, g2)
                .map_err(|e| format!("{e:?}"))?;
            let g3 = ring
                .buffer_slot(bslot)
                .map_err(|e| format!("{e:?}"))?
                .generation;
            if g3 <= g2 {
                return Err(format!(
                    "return did not advance buffer gen: g2={g2} g3={g3}"
                ));
            }
            ring.complete_op(
                OpId(5),
                0,
                CqeStatus::Ok,
                u64::from(SCENARIO_BUF_BYTES),
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            // Submitting g1 and g2 MUST both emit StaleBufferGeneration, while g3 succeeds!
            for (ud, stale_g) in [(51u64, g1), (52, g2)] {
                let _ = ring
                    .user_publish_sqe(Sqe {
                        user_data: ud,
                        flags: 0,
                        op: SqeOp::ReadRegisteredBuf {
                            buf_slot: bslot,
                            buf_gen: stale_g,
                        },
                        explicit_cx: None,
                    })
                    .map_err(|e| format!("{e:?}"))?;
            }
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 53,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: bslot,
                        buf_gen: g3,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s0 = ring.peek_unread_cqe(0).ok_or("missing stale g1 CQE")?;
            let s1 = ring.peek_unread_cqe(1).ok_or("missing stale g2 CQE")?;
            if s0.error != Some(CqeError::StaleBufferGeneration)
                || s1.error != Some(CqeError::StaleBufferGeneration)
                || ring.buffer_slot(bslot).map_err(|e| format!("{e:?}"))?.state
                    != RegBufState::InFlight(OpId(8))
            {
                return Err(format!("stale buffer gens accepted: s0={s0:?} s1={s1:?}"));
            }
            // Cancelling in-flight OpId(8) MUST advance gen g3 -> g4 and reject g3!
            ring.complete_op(OpId(8), 0, CqeStatus::Cancelled, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let g4 = ring
                .buffer_slot(bslot)
                .map_err(|e| format!("{e:?}"))?
                .generation;
            if g4 <= g3 {
                return Err(format!(
                    "cancel did not advance buffer gen: g3={g3} g4={g4}"
                ));
            }
            ring.user_index.cq_head.value = ring.header().cq_tail;
            ring.reconcile_user_cq_head()
                .map_err(|e| format!("{e:?}"))?;
            let _ = ring
                .user_publish_sqe(Sqe {
                    user_data: 54,
                    flags: 0,
                    op: SqeOp::ReadRegisteredBuf {
                        buf_slot: bslot,
                        buf_gen: g3,
                    },
                    explicit_cx: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = ring.peek_unread_cqe(0).ok_or("missing stale g3 CQE")?;
            if s2.error != Some(CqeError::StaleBufferGeneration) {
                return Err(format!("stale g3 accepted after cancel: {s2:?}"));
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9qmnm.1\",\"case\":\"{case_id}\",\"op_gen_enforced\":true,\"buf_gens\":[{g1},{g2},{g3},{g4}]}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc08 case `{other}`")),
    }
}

fn cmd_nuc17(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let gw = GatewayMapping {
        base_va: 0x0000_7FFF_F000_0000,
        mapping_id: 0x5EA1_u64.wrapping_add(0x4000),
        sealed: true,
        pinned: true,
    };
    let mut disp = GatewayDispatcher::new();
    match case_id {
        "fos-fp06-linux-copied-stub-and-unknown-version-refused" => {
            // 1. Linux process CANNOT hold a gateway and executing copied stub OR former gateway VA
            // routes strictly to Graft (NEVER dispatching a privileged native operation!).
            if ProcessSpace::new(1, Personality::Linux, Some(gw)).err()
                != Some(AbiErr::AccessDenied)
            {
                return Err("Linux space allowed live gateway".into());
            }
            let mut linux_space =
                ProcessSpace::new(1, Personality::Linux, None).map_err(|e| format!("{e:?}"))?;
            let _ = linux_space.install_linux_sandbox();
            let linux_copied = TrapRequest {
                trap_pc: 0x0000_0000_0040_1000, // copied stub VA
                observed_mapping_id: 0x9999,
                observed_as_gen: linux_space.as_generation,
                abi_version: NATIVE_ABI_VERSION,
                call_number: 0,
                handle: 1,
                arg_size_bytes: 16,
                unknown_tail_nonzero: false,
                reserved_flags: 0,
                call_deadline_expired: false,
                cx_deadline_expired: false,
                audit_degraded: false,
                ring_gen_operand: None,
            };
            let linux_same_va = TrapRequest {
                trap_pc: gw.base_va, // former gateway VA!
                observed_mapping_id: gw.mapping_id,
                ..linux_copied
            };
            let r1 = disp.dispatch_trap(&mut linux_space, &linux_copied);
            let r2 = disp.dispatch_trap(&mut linux_space, &linux_same_va);
            if !matches!(
                r1,
                TrapDisposition::RouteToGraft {
                    raw_registers_preserved: true,
                    seccomp_pre_lookup: true
                }
            ) || !matches!(
                r2,
                TrapDisposition::RouteToGraft {
                    raw_registers_preserved: true,
                    seccomp_pre_lookup: true
                }
            ) || disp.privileged_dispatches() != 0
            {
                return Err(format!(
                    "Linux gateway probe leaked dispatch: r1={r1:?} r2={r2:?}"
                ));
            }

            // 2. Native process: unknown native ABI version -> AbiMismatch; copied stub -> FaultOffGateway!
            let mut native_space = ProcessSpace::new(2, Personality::Native, Some(gw))
                .map_err(|e| format!("{e:?}"))?;
            let bad_ver = TrapRequest {
                trap_pc: gw.base_va,
                observed_mapping_id: gw.mapping_id,
                observed_as_gen: native_space.as_generation,
                abi_version: 99,
                call_number: 0,
                handle: 1,
                arg_size_bytes: 16,
                unknown_tail_nonzero: false,
                reserved_flags: 0,
                call_deadline_expired: false,
                cx_deadline_expired: false,
                audit_degraded: false,
                ring_gen_operand: None,
            };
            let copied_native = TrapRequest {
                trap_pc: 0x0000_0000_0040_2000,
                observed_mapping_id: 0xBEEF,
                abi_version: NATIVE_ABI_VERSION,
                ..bad_ver
            };
            if disp.dispatch_trap(&mut native_space, &bad_ver)
                != (TrapDisposition::NativeDispatched {
                    call_name: "abi_mismatch",
                    outcome: AbiOutcome::Err(AbiErr::AbiMismatch),
                })
                || disp.dispatch_trap(&mut native_space, &copied_native)
                    != TrapDisposition::FaultOffGateway
                || disp.privileged_dispatches() != 0
            {
                return Err("unknown version or copied native stub dispatched!".into());
            }

            // 3. Hybrid process: rejects Linux sandbox (`seccomp`/`Landlock`), allows authorized gateway stub,
            // routes off-gateway to Graft, and clean Linux exec downgrade fences gateway, rings & handles!
            let mut hybrid = ProcessSpace::new(3, Personality::Hybrid, Some(gw))
                .map_err(|e| format!("{e:?}"))?;
            hybrid
                .attach_ring(42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            hybrid
                .attach_handle(7, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if hybrid.install_linux_sandbox() != AbiOutcome::Err(AbiErr::Unsupported) {
                return Err("Hybrid accepted Linux-only sandbox".into());
            }
            let valid_hybrid = TrapRequest {
                trap_pc: gw.base_va, // abi_query
                observed_mapping_id: gw.mapping_id,
                observed_as_gen: hybrid.as_generation,
                abi_version: NATIVE_ABI_VERSION,
                call_number: 0,
                handle: 7,
                arg_size_bytes: 16,
                unknown_tail_nonzero: false,
                reserved_flags: 0,
                call_deadline_expired: false,
                cx_deadline_expired: false,
                audit_degraded: false,
                ring_gen_operand: Some(42),
            };
            if disp.dispatch_trap(&mut hybrid, &valid_hybrid)
                != (TrapDisposition::NativeDispatched {
                    call_name: "abi_query",
                    outcome: AbiOutcome::Ok(u64::from(NATIVE_ABI_VERSION)),
                })
            {
                return Err("authorized Hybrid abi_query failed".into());
            }
            // Clean Linux exec downgrade strips gateway, bumps AS gen, fences rings/handles, forbids re-promote!
            let _ = hybrid.downgrade_to_linux_exec();
            if hybrid.gateway.is_some()
                || !hybrid.live_ring_gens.is_empty()
                || !hybrid.live_native_handles.is_empty()
                || hybrid.attempt_promote(Personality::Hybrid)
                    != AbiOutcome::Err(AbiErr::AccessDenied)
            {
                return Err("Hybrid -> Linux downgrade did not fence native state".into());
            }
            // Post-downgrade trap at former gateway VA MUST route to Graft, NEVER dispatch native!
            let post_down = disp.dispatch_trap(&mut hybrid, &valid_hybrid);
            if !matches!(post_down, TrapDisposition::RouteToGraft { .. })
                || disp.privileged_dispatches() != 1
            {
                return Err(format!(
                    "post-downgrade gateway trap dispatched: {post_down:?}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-fp06\",\"case\":\"{case_id}\",\"linux_routed_to_graft\":true,\"unknown_version_refused\":true,\"hybrid_downgrade_fenced\":true,\"privileged_dispatches\":1}}"
            );
            Ok(())
        }
        "fos-0wgt-sync-refusal-vs-consumed-invalid-ring-entry" => {
            let mut space = ProcessSpace::new(4, Personality::Native, Some(gw))
                .map_err(|e| format!("{e:?}"))?;
            let mut ring = CompletionRing::try_new(
                default_ring_layout(PAGE_SIZE as u32),
                8,
                8,
                1,
                10,
                1,
                0,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let lbl = LabelSet::new(1, 8, 0, 1);

            // Compare synchronous refusal (immediate BadHandle, 0 CQEs) vs consumed invalid ring entry
            // (`ring_enter` admits 1 SQE and emits exact 1 identified InvalidOperand CQE)!
            let invalid_sqe = Sqe {
                user_data: 0x0000_CAFE_1701,
                flags: 0,
                op: SqeOp::AddCredits {
                    target_op_id: OpId(99),
                    target_op_gen: 1,
                    delta: 2,
                },
                explicit_cx: None,
            };
            let cmp = disp
                .compare_sync_refusal_vs_invalid_ring_entry(
                    &mut space,
                    &mut ring,
                    1,
                    Rights::READ.union(Rights::WRITE),
                    lbl,
                    invalid_sqe,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if cmp.sync_outcome != AbiOutcome::Err(AbiErr::BadHandle)
                || cmp.sync_cqes_emitted != 0
                || cmp.ring_admitted != 1
                || cmp.ring_cqe.user_data != 0x0000_CAFE_1701
                || cmp.ring_cqe.status != CqeStatus::InvalidOperand
            {
                return Err(format!("sync vs ring comparison mismatch: {cmp:?}"));
            }

            // Appendix A.2 & A.7 rules:
            // - Call deadline -> Err(TimedOut) [retry], Cx deadline -> Cancelled(Deadline) (never conflated!)
            // - Audit degraded -> AuditDegraded on kind S (`channel_send`), exempt on `handle_revoke`!
            // - Non-zero unknown extension tail -> Unsupported; all-zero longer struct accepted!
            let base_send = TrapRequest {
                trap_pc: gw.base_va + 15 * GATEWAY_STUB_STRIDE, // channel_send
                observed_mapping_id: gw.mapping_id,
                observed_as_gen: space.as_generation,
                abi_version: NATIVE_ABI_VERSION,
                call_number: 15,
                handle: 1,
                arg_size_bytes: 40,
                unknown_tail_nonzero: false,
                reserved_flags: 0,
                call_deadline_expired: false,
                cx_deadline_expired: false,
                audit_degraded: false,
                ring_gen_operand: None,
            };
            let call_to = disp.dispatch_trap(
                &mut space,
                &TrapRequest {
                    call_deadline_expired: true,
                    ..base_send
                },
            );
            let cx_to = disp.dispatch_trap(
                &mut space,
                &TrapRequest {
                    cx_deadline_expired: true,
                    ..base_send
                },
            );
            let audit_refuse = disp.dispatch_trap(
                &mut space,
                &TrapRequest {
                    audit_degraded: true,
                    ..base_send
                },
            );
            let revoke_exempt = disp.dispatch_trap(
                &mut space,
                &TrapRequest {
                    trap_pc: gw.base_va + 4 * GATEWAY_STUB_STRIDE, // handle_revoke
                    call_number: 4,
                    arg_size_bytes: 16,
                    audit_degraded: true,
                    ..base_send
                },
            );
            let tail_nonzero = disp.dispatch_trap(
                &mut space,
                &TrapRequest {
                    arg_size_bytes: 64,
                    unknown_tail_nonzero: true,
                    ..base_send
                },
            );
            if call_to
                != (TrapDisposition::NativeDispatched {
                    call_name: "channel_send",
                    outcome: AbiOutcome::Err(AbiErr::TimedOut),
                })
                || cx_to
                    != (TrapDisposition::NativeDispatched {
                        call_name: "channel_send",
                        outcome: AbiOutcome::Cancelled(CancelKind::Deadline),
                    })
                || audit_refuse
                    != (TrapDisposition::NativeDispatched {
                        call_name: "channel_send",
                        outcome: AbiOutcome::Err(AbiErr::AuditDegraded),
                    })
                || revoke_exempt
                    != (TrapDisposition::NativeDispatched {
                        call_name: "handle_revoke",
                        outcome: AbiOutcome::Ok(0),
                    })
                || tail_nonzero
                    != (TrapDisposition::NativeDispatched {
                        call_name: "channel_send",
                        outcome: AbiOutcome::Err(AbiErr::Unsupported),
                    })
                || AbiErr::TimedOut.retry_class() != RetryClass::Retry
                || AbiErr::BadHandle.retry_class() != RetryClass::Never
            {
                return Err("Appendix A.2/A.7 outcome separation failed".into());
            }

            // Control page (zero-trap clock_read & checkpoint) + Team page grace cap + 512-iter ABI fuzz!
            let cp = ControlPage {
                generation: 1,
                cancel_pending: true,
                cancel_kind: Some(CancelKind::User),
                coarse_budget_cost: 50,
                coarse_budget_cpu: 500,
                deadline_ns: 9999,
                cpu_id: 2,
                team_generation: 3,
                team_running: true,
                clone_generation: 1,
                clock_now_ns: 123_456,
            };
            let tp = TeamPage {
                barrier_mark: 1,
                requested_deferral_ns: 999_999_999,
            };
            let fuzz_iters = run_abi_fuzz_campaign(0x517C_C1B7_2722_1701, 512)
                .map_err(|e| format!("ABI fuzz failed: {e}"))?;
            if gateway_clock_read(&cp) != 123_456
                || gateway_checkpoint(&cp) != AbiOutcome::Cancelled(CancelKind::User)
                || bounded_team_deferral_ns(&tp, 50_000) != 50_000
                || fuzz_iters != 512
                || NATIVE_CALL_TABLE.len() != 27
            {
                return Err("control/team page or ABI fuzz invariant failed".into());
            }
            ring.verify_invariants(true).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-0wgt\",\"case\":\"{case_id}\",\"sync_cqes\":0,\"ring_admitted\":1,\"cqe_user_data\":{},\"fuzz_iterations\":{fuzz_iters},\"call_count\":{}}}",
                cmp.ring_cqe.user_data,
                NATIVE_CALL_TABLE.len()
            );
            Ok(())
        }
        "abi-table" => {
            let mut entries = Vec::with_capacity(NATIVE_CALL_TABLE.len());
            for d in &NATIVE_CALL_TABLE {
                entries.push(format!(
                    "{{\"number\":{},\"name\":\"{}\",\"stub_offset\":{}}}",
                    d.number, d.name, d.stub_offset
                ));
            }
            println!(
                "{{\"version\":{},\"calls\":[{}]}}",
                NATIVE_ABI_VERSION,
                entries.join(",")
            );
            Ok(())
        }
        other => Err(format!("unknown nuc17 case `{other}`")),
    }
}

fn cmd_nuc11(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let mut pm = ProcessManager::try_new(ROOT_REGION, &mut alloc).map_err(|e| format!("{e:?}"))?;
    let lbl_base = LabelSet::new(0x01, 0x0F, 0x01, 0x01);
    let lbl_h1 = LabelSet::new(0x02, 0x0F, 0x01, 0x01);
    let lbl_h2 = LabelSet::new(0x04, 0x0F, 0x01, 0x01);

    let (g1, g1_gen) = pm
        .register_grant(101, Rights::READ.union(Rights::WRITE), lbl_h1, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;
    let (g2, g2_gen) = pm
        .register_grant(202, Rights::READ, lbl_h2, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;

    let base_mappings = [
        ProcessMapping {
            va: 0x0040_0000,
            backing_id: 10,
            wipe_on_clone: false,
            no_dump: false,
            is_alias_of_wipe: false,
            bytes: [0x11; MAPPING_BYTES],
        },
        ProcessMapping {
            va: 0x0060_0000,
            backing_id: 20,
            wipe_on_clone: true,
            no_dump: false,
            is_alias_of_wipe: false,
            bytes: [0x00; MAPPING_BYTES],
        },
        ProcessMapping {
            va: 0x0070_0000,
            backing_id: 20, // alias of backing_id 20 (WIPE_ON_CLONE)!
            wipe_on_clone: false,
            no_dump: false,
            is_alias_of_wipe: false,
            bytes: [0x00; MAPPING_BYTES],
        },
    ];

    match case_id {
        "fos-nwsa-stale-grant-refuses-spawn-no-partial-table" => {
            // Revoke g2 so manifest contains 1 valid grant + 1 stale grant!
            pm.revoke_grant(g2).map_err(|e| format!("{e:?}"))?;
            let stale_handles = [
                SpawnHandleEntry {
                    target_slot: 0,
                    grant_id: g1,
                    expected_gen: g1_gen,
                    requested_rights: Rights::READ,
                },
                SpawnHandleEntry {
                    target_slot: 1,
                    grant_id: g2,
                    expected_gen: g2_gen,
                    requested_rights: Rights::READ,
                },
            ];
            let stale_spec = SpawnSpec {
                executable_digest: 0xABCD_1101,
                executable_sealed: true,
                depot_admitted: true,
                personality: Personality::Native,
                isolation_domain: 1,
                parent: SpawnParent::CallerRegion(ROOT_REGION),
                spawner_label: lbl_base,
                derived_cx_label: lbl_base,
                args_label: lbl_base,
                handles: &stale_handles,
                mappings: &base_mappings,
                deadline_ns: 1000,
                cancelled: false,
            };
            let before_procs = pm.process_count();
            let before_regs = pm.open_region_count();
            if pm.process_spawn(&stale_spec, &mut alloc) != Err(ProcessError::StaleGrant) {
                return Err("stale grant in spawn manifest was not refused".into());
            }
            if pm.process_count() != before_procs || pm.open_region_count() != before_regs {
                return Err("failed stale-grant spawn published partial process or region".into());
            }

            // Unsealed/unadmitted executable (`FOS-INV-22`), missing `OPEN_CHILD`, missing `SPAWN_IN`,
            // duplicate slots, cancelled & timed-out spawns MUST all refuse without leaking a process!
            let valid_handles = [SpawnHandleEntry {
                target_slot: 3,
                grant_id: g1,
                expected_gen: g1_gen,
                requested_rights: Rights::READ,
            }];
            let valid_spec = SpawnSpec {
                handles: &valid_handles,
                ..stale_spec
            };
            let unsealed = SpawnSpec {
                executable_sealed: false,
                ..valid_spec.clone()
            };
            let no_open_child = SpawnSpec {
                parent: SpawnParent::ExplicitRegion {
                    region: ROOT_REGION,
                    has_open_child: false,
                },
                ..valid_spec.clone()
            };
            let no_spawn_in = SpawnSpec {
                parent: SpawnParent::ZoneRoot {
                    zone_id: 7,
                    root_region: ROOT_REGION,
                    has_spawn_in: false,
                },
                ..valid_spec.clone()
            };
            if pm.process_spawn(&unsealed, &mut alloc)
                != Err(ProcessError::ExecutableNotSealedOrAdmitted)
                || pm.process_spawn(&no_open_child, &mut alloc)
                    != Err(ProcessError::MissingParentRight)
                || pm.process_spawn(&no_spawn_in, &mut alloc)
                    != Err(ProcessError::MissingParentRight)
            {
                return Err("executable sealing or parent-right check failed".into());
            }

            // Valid spawn under explicit ZoneRoot with SPAWN_IN creates exact handle table + label floor!
            let zone_spec = SpawnSpec {
                parent: SpawnParent::ZoneRoot {
                    zone_id: 7,
                    root_region: ROOT_REGION,
                    has_spawn_in: true,
                },
                ..valid_spec
            };
            let pid = pm
                .process_spawn(&zone_spec, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p = pm.process(pid).map_err(|e| format!("{e:?}"))?;
            let expected_floor = lbl_base.join(lbl_h1);
            if p.handles.len() != 1
                || p.handles.as_slice()[0].slot != 3
                || p.handles.as_slice()[0].object_id != 101
                || p.handles.as_slice()[0].rights != Rights::READ
                || p.effective_label != expected_floor
            {
                return Err("spawned handle table or FOS-INV-12 label floor mismatch".into());
            }
            pm.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let exit = pm
                .exit_process(pid, RegionOutcome::Ok, 0)
                .map_err(|e| format!("{e:?}"))?;
            if exit != (RegionOutcome::Ok, 0) {
                return Err("unexpected process exit outcome".into());
            }
            pm.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-nwsa\",\"case\":\"{case_id}\",\"stale_grant_refused\":true,\"no_partial_table\":true,\"exact_handles\":1,\"label_floor_ok\":true}}"
            );
            Ok(())
        }
        "fos-s8qu-wipe-on-clone-sentinel-and-cold-template-parity" => {
            let handles = [
                SpawnHandleEntry {
                    target_slot: 0,
                    grant_id: g1,
                    expected_gen: g1_gen,
                    requested_rights: Rights::READ,
                },
                SpawnHandleEntry {
                    target_slot: 1,
                    grant_id: g2,
                    expected_gen: g2_gen,
                    requested_rights: Rights::READ,
                },
            ];
            let spec = SpawnSpec {
                executable_digest: 0xABCD_1102,
                executable_sealed: true,
                depot_admitted: true,
                personality: Personality::Native,
                isolation_domain: 1,
                parent: SpawnParent::ExplicitRegion {
                    region: ROOT_REGION,
                    has_open_child: true,
                },
                spawner_label: lbl_base,
                derived_cx_label: lbl_base,
                args_label: lbl_base,
                handles: &handles,
                mappings: &base_mappings,
                deadline_ns: 1000,
                cancelled: false,
            };

            // 1. Spawn template source process, seed non-zero sentinel 0xA5 in BOTH WIPE_ON_CLONE and its alias!
            let src_pid = pm
                .process_spawn(&spec, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pm.write_mapping_bytes(src_pid, 1, 0xA5)
                .map_err(|e| format!("{e:?}"))?;
            pm.write_mapping_bytes(src_pid, 2, 0xA5)
                .map_err(|e| format!("{e:?}"))?;

            // 2. Kernel quiescence checks MUST reject multi-threaded or obligated process EVEN when
            //    `declared_snapshot_safe == true`!
            pm.set_hygiene(
                src_pid,
                ProcessHygiene {
                    thread_count: 2,
                    declared_snapshot_safe: true,
                    ..ProcessHygiene::default()
                },
            )
            .map_err(|e| format!("{e:?}"))?;
            if pm.template_create(src_pid, true, &mut alloc) != Err(ProcessError::NotSingleThreaded)
            {
                return Err("multi-thread template was not rejected".into());
            }
            pm.set_hygiene(
                src_pid,
                ProcessHygiene {
                    in_flight_obligations: 1,
                    declared_snapshot_safe: true,
                    ..ProcessHygiene::default()
                },
            )
            .map_err(|e| format!("{e:?}"))?;
            if pm.template_create(src_pid, true, &mut alloc)
                != Err(ProcessError::ObligationsInFlight)
            {
                return Err("obligated template was not rejected".into());
            }
            // Restore clean quiescence and refuse without snapshot right!
            pm.set_hygiene(src_pid, ProcessHygiene::default())
                .map_err(|e| format!("{e:?}"))?;
            if pm.template_create(src_pid, false, &mut alloc)
                != Err(ProcessError::MissingSnapshotRight)
            {
                return Err("missing snapshot right was not rejected".into());
            }

            let tpl = pm
                .template_create(src_pid, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // 3. Cross-domain reuse MUST fail without recheck OR when caller label does not dominate retained floor!
            let cross_spec = SpawnSpec {
                isolation_domain: 2,
                handles: &[], // does NOT carry lbl_h1 | lbl_h2!
                ..spec.clone()
            };
            if pm.template_spawn(tpl, &cross_spec, false, &mut alloc)
                != Err(ProcessError::CrossDomainTemplateDenied)
                || pm.template_spawn(tpl, &cross_spec, true, &mut alloc)
                    != Err(ProcessError::TemplateLabelFloorViolated)
            {
                return Err("cross-domain template floor guard failed".into());
            }

            // 4. Cold spawn vs Template spawn of ONE specification:
            //    handles, unaffected mappings, labels identical; WIPE_ON_CLONE + alias 100% zeroed;
            //    clone_generation strictly distinct!
            let cold_pid = pm
                .process_spawn(&spec, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tpl_pid = pm
                .template_spawn(tpl, &spec, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let rep = pm
                .compare_cold_vs_template(cold_pid, tpl_pid)
                .map_err(|e| format!("{e:?}"))?;
            let tpl_proc = pm.process(tpl_pid).map_err(|e| format!("{e:?}"))?;
            let alias_zero = tpl_proc.mappings.as_slice()[2].bytes == [0u8; MAPPING_BYTES];
            if !rep.handles_identical
                || !rep.unaffected_mappings_identical
                || !rep.wipe_ranges_all_zero
                || !alias_zero
                || !rep.labels_identical
                || !rep.clone_generations_distinct
            {
                return Err(format!(
                    "cold vs template mismatch: rep={rep:?} alias_zero={alias_zero}"
                ));
            }
            pm.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-s8qu\",\"case\":\"{case_id}\",\"wipe_ranges_all_zero\":true,\"alias_zeroed\":true,\"cold_template_parity\":true,\"clone_generations_distinct\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc11 case `{other}`")),
    }
}

fn cmd_nuc20(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-24zq-zero-grace-noncooperative-guest-bounded-detach" => {
            let mut rt = FinalizerRuntime::new();
            // Cancelled caller region with ZERO user grace (`user_grace_cpu = 0`)!
            let r_cancel = rt
                .create_region(100, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Unrelated healthy client region on the SAME isolated server domain (dom 10)!
            let r_other = rt
                .create_region(100, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Non-cooperative spinning member + non-cooperative isolated guest (during mutation)
            // + nested child guest + unrelated healthy client guest!
            rt.add_member(1, r_cancel, false, 16, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.add_guest(
                100,
                r_cancel,
                10,
                true,
                false,
                GuestPhase::DuringMutation,
                false,
                25,
                24,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            rt.add_guest(
                101,
                r_other, // nested adoption carried on behalf of guest 100!
                11,
                true,
                false,
                GuestPhase::NestedAdoption {
                    parent_guest_id: 100,
                },
                false,
                15,
                20,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            rt.add_guest(
                200,
                r_other,
                10, // same isolated server domain as guest 100!
                true,
                true,
                GuestPhase::Normal,
                false,
                25,
                4,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            rt.cancel_region(r_cancel, CancelKind::User)
                .map_err(|e| format!("{e:?}"))?;
            let rep = rt
                .drive_forced_finalization(r_cancel, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rep.steps_taken > PREEMPTION_POINT_BOUND
                || rep.members_terminated != 1
                || rep.guests_detached != 2
                || rep.server_faulted
                || rt.region(r_cancel).map_err(|e| format!("{e:?}"))?.phase != RegionPhase::Closed
                || rt.guest_disposition(100)
                    != Ok(ActorDisposition::DetachedCancelledTombstone {
                        server_grace_cpu: 25,
                    })
                || rt.guest_disposition(101)
                    != Ok(ActorDisposition::DetachedCancelledTombstone {
                        server_grace_cpu: 15,
                    })
            {
                return Err(format!("unexpected forced finalization report: {rep:?}"));
            }

            // Unrelated healthy client on same isolated domain completes cleanly with ZERO collateral damage!
            rt.complete_client_guest(200)
                .map_err(|e| format!("{e:?}"))?;
            if rt.completed_unrelated_clients() != 1 {
                return Err("unrelated client progress was blocked".into());
            }

            // §10.4 unisolated shared-heap lock-holding guest fences ONLY its own domain (dom 99)!
            let r_uniso = rt
                .create_region(100, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.add_guest(
                300,
                r_uniso,
                99,
                false, // unisolated shared heap!
                false,
                GuestPhase::HoldingLock,
                true,
                10,
                12,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            rt.cancel_region(r_uniso, CancelKind::Deadline)
                .map_err(|e| format!("{e:?}"))?;
            let rep_u = rt
                .drive_forced_finalization(r_uniso, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if !rep_u.server_faulted {
                return Err("unisolated lock-holding guest did not fence shared domain".into());
            }

            // Negative control (`FOS-INV-08`): actor exceeding PREEMPTION_POINT_BOUND MUST trip error
            // atomically WITHOUT leaving the region partially mutated!
            let r_over = rt
                .create_region(100, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.add_member(9, r_over, false, PREEMPTION_POINT_BOUND + 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.cancel_region(r_over, CancelKind::User)
                .map_err(|e| format!("{e:?}"))?;
            if rt.drive_forced_finalization(r_over, &mut alloc)
                != Err(FinalizerError::PreemptionBoundExceeded {
                    steps_without_yield: PREEMPTION_POINT_BOUND + 1,
                    bound: PREEMPTION_POINT_BOUND,
                })
                || rt.region(r_over).map_err(|e| format!("{e:?}"))?.phase != RegionPhase::Draining
            {
                return Err("over-bound actor did not trip atomic PreemptionBoundExceeded".into());
            }

            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-24zq\",\"case\":\"{case_id}\",\"steps_taken\":{},\"bound\":{PREEMPTION_POINT_BOUND},\"guests_detached\":{},\"unrelated_clients_completed\":1,\"unisolated_fenced\":true,\"over_bound_caught\":true}}",
                rep.steps_taken, rep.guests_detached
            );
            Ok(())
        }
        "fos-qp8s-foreign-mapping-reserve-escrow-recall-and-pacer" => {
            let mut rt = FinalizerRuntime::new();
            // Fixed object_id = 1, zero refill, exact budget for K = 6 foreign mappings (6 * 2 = 12 CPU)!
            let k_max = 6u64;
            let reg = rt
                .create_region(k_max * TEARDOWN_RESERVE_PER_MAPPING, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            for _ in 0..k_max {
                rt.register_foreign_mapping(1, reg, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            // Mapping K+1 MUST be refused cleanly as UnfundedTeardownRefused!
            if rt.register_foreign_mapping(1, reg, &mut alloc)
                != Err(FinalizerError::UnfundedTeardownRefused)
            {
                return Err("unfunded foreign mapping K+1 was not refused".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;

            // Cancel and forcibly finalize -> all K foreign mappings retire via pre-reserved protected CPU!
            rt.cancel_region(reg, CancelKind::CostBudget)
                .map_err(|e| format!("{e:?}"))?;
            let rep = rt
                .drive_forced_finalization(reg, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rep.foreign_mappings_retired != k_max as u32
                || rt
                    .region(reg)
                    .map_err(|e| format!("{e:?}"))?
                    .teardown_spent_cpu
                    != k_max * TEARDOWN_RESERVE_PER_MAPPING
            {
                return Err(format!("foreign mapping retirement mismatch: {rep:?}"));
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;

            // Seeded fault control: inject missing reservation -> verify_invariants() MUST catch it!
            let mut fault_rt = FinalizerRuntime::new();
            let freg = fault_rt
                .create_region(10, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fault_rt
                .inject_unfunded_mapping_for_test(1, freg, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if fault_rt.verify_invariants()
                != Err(FinalizerError::InvariantViolation(
                    "missing foreign teardown reservation",
                ))
            {
                return Err("seeded unfunded foreign mapping was NOT caught by oracle".into());
            }

            // Per-CPU escrow conservation across 8 CPUs with draws, spends, single-CPU & global recalls!
            let mut escrow = PerCpuEscrow::new(8, 10_000).map_err(|e| format!("{e:?}"))?;
            for cpu in 0..8usize {
                escrow
                    .draw(cpu, 500 + (cpu as u64) * 50)
                    .map_err(|e| format!("{e:?}"))?;
                escrow
                    .spend_local(cpu, 120 + (cpu as u64) * 10)
                    .map_err(|e| format!("{e:?}"))?;
                escrow.verify_conservation().map_err(|e| format!("{e:?}"))?;
            }
            let _ = escrow.recall_cpu(3).map_err(|e| format!("{e:?}"))?;
            escrow.verify_conservation().map_err(|e| format!("{e:?}"))?;
            let _ = escrow.recall_all();
            escrow.verify_conservation().map_err(|e| format!("{e:?}"))?;
            if escrow.cpu_balance.iter().any(|&b| b != 0) {
                return Err("recall_all left non-zero CPU escrow balance".into());
            }

            // BudgetPacer property check over 200 deterministic seeded tuples: sum(refills) == total_carve!
            let mut seed = 0x2020_F051_0000_0001_u64;
            for _ in 0..200 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let total_carve = (seed % 5000) + 1;
                let per_period = ((seed >> 16) % 97) + 1;
                let period_ns = ((seed >> 32) % 250) + 1;
                let start_ns = (seed >> 48) % 1000;
                let mut pacer = BudgetPacer::new(total_carve, per_period, period_ns, start_ns)
                    .map_err(|e| format!("{e:?}"))?;
                let mut now = start_ns;
                let mut sum = 0u64;
                while pacer.remaining() > 0 {
                    sum += pacer.tick(now);
                    now = now.saturating_add(period_ns * (((seed >> 8) % 3) + 1));
                }
                // Extra ticks after exhaustion MUST release 0!
                sum += pacer.tick(now.saturating_add(period_ns * 10));
                if sum != total_carve {
                    return Err(format!(
                        "pacer sum {sum} != total_carve {total_carve} (per={per_period}, period={period_ns})"
                    ));
                }
            }

            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qp8s\",\"case\":\"{case_id}\",\"foreign_mappings_retired\":{k_max},\"unfunded_refused\":true,\"fault_control_caught\":true,\"escrow_cpus\":8,\"pacer_trials\":200}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc20 case `{other}`")),
    }
}

fn cmd_nuc12(case_id: &str) -> Result<(), String> {
    match case_id {
        "fos-3c5l-saturate-ordinary-preserve-handle-allow-teardown" => {
            nuc02_steps::run_steps("fos-3c5l", nuc12_reserve_steps)?;
            // Regression: failed `audited_sync_handle_move` MUST release its internal ordinary
            // reservation so the sole ordinary slot is never leaked!
            let mut u = AllocBudget::unlimited();
            let mut rt =
                EvidenceRuntime::try_new(1, 1, 1, 1, &mut u).map_err(|e| format!("{e:?}"))?;
            rt.add_region_node(0, None, 0, &mut u)
                .map_err(|e| format!("{e:?}"))?;
            rt.add_region_node(1, Some(0), 1, &mut u)
                .map_err(|e| format!("{e:?}"))?;
            rt.add_region_node(2, Some(0), 2, &mut u)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_handle(9, 1, ObjectKind::File, &mut u)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_zone(1, 0, 2 * AUDIT_RECORD_BYTES, &mut u)
                .map_err(|e| format!("{e:?}"))?;
            if rt.audited_sync_handle_move(1, 9, 1, 999, true, &mut u)
                != Err(EvidenceError::InvalidRegion)
                || rt.audited_sync_handle_move(1, 9, 2, 1, true, &mut u)
                    != Err(EvidenceError::HandleNotOwnedByCaller)
            {
                return Err("expected InvalidRegion/HandleNotOwnedByCaller rollback".into());
            }
            // Sole ordinary slot MUST remain available after rollback!
            let res = rt
                .try_reserve_ordinary_sync(1, &mut u)
                .map_err(|e| format!("leaked audit reservation after failure: {e:?}"))?;
            let _ = res;
            Ok(())
        }
        "fos-14yn-telemetry-overflow-audit-degraded-and-scoped-enum" => {
            nuc02_steps::run_steps("fos-14yn", nuc12_inspect_steps)
        }
        "fos-gkmu6-tracepoint-rings-scoped-by-inspect" => {
            nuc02_steps::run_steps("fos-gkmu6", nuc12_trace_steps)
        }
        "fos-5danj-region-teardown-completes-with-consumer-stopped" => {
            nuc02_steps::run_steps("fos-5danj", nuc12_teardown_steps)
        }
        other => Err(format!("unknown nuc12 case `{other}`")),
    }
}

/// `fos-3c5l` (`§7.10`, `FOS-INV-33`) with the evidence consumer stopped. Records each step and
/// judges nothing: `scripts/test_nuc12_e2e.py` compares the trace with a table written from §7.10.
fn nuc12_reserve_steps(s: &mut nuc02_steps::Steps) -> Result<(), String> {
    const INIT: usize = 0;
    const BLOCKD: u64 = 0xB10C;
    const WITNESSD: u64 = 0x317E;
    const ORDINARY_SPAWN: u64 = 0x5EA7;
    let mut alloc = AllocBudget::unlimited();
    let e = |e: EvidenceError| format!("{e:?}");
    // 2 ordinary slots, 2 teardown, 2 supervision, 4 telemetry; init is region 0.
    let mut rt = EvidenceRuntime::try_new(2, 2, 2, 4, &mut alloc).map_err(e)?;
    rt.add_region_node(INIT, None, 0, &mut alloc).map_err(e)?;
    rt.add_region_node(1, Some(INIT), 1, &mut alloc)
        .map_err(e)?;
    rt.add_region_node(2, Some(INIT), 2, &mut alloc)
        .map_err(e)?;
    rt.register_handle(501, 1, ObjectKind::File, &mut alloc)
        .map_err(e)?;
    rt.register_zone(1, 0, 3 * AUDIT_RECORD_BYTES, &mut alloc)
        .map_err(e)?;
    rt.register_zone(2, 0, 3 * AUDIT_RECORD_BYTES, &mut alloc)
        .map_err(e)?;
    let handle_501 = |rt: &EvidenceRuntime| {
        rt.handle(501).map_or_else(
            || "missing".to_string(),
            |h| format!("owner={} gen={}", h.owner_region, h.generation),
        )
    };

    s.note(
        "supervision restart before bind",
        rt.emit_supervision_restart(INIT, BLOCKD, &mut alloc),
    );
    s.note(
        "bind init to blockd and witnessd",
        rt.bind_supervision(INIT, &[BLOCKD, WITNESSD], &mut alloc),
    );
    s.note(
        "bind again",
        rt.bind_supervision(1, &[ORDINARY_SPAWN], &mut alloc),
    );

    // Rule 2: zone 1 may not take zone 2's first slot; then the ordinary ring is full.
    // Region n lives in zone n.
    fn ordinary(
        rt: &mut EvidenceRuntime,
        region: usize,
        detail: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        let r = rt.try_reserve_ordinary_sync(region as u64, alloc)?;
        rt.commit_ordinary_audit(r.id, region, AuditKind::FlowDenial, detail, alloc)
            .map(|_| ())
    }
    s.note(
        "zone 1 first ordinary record",
        ordinary(&mut rt, 1, 10, &mut alloc),
    );
    s.note(
        "zone 1 second slot while zone 2 has none",
        rt.try_reserve_ordinary_sync(1, &mut alloc).map(|_| ()),
    );
    s.note(
        "zone 2 first ordinary record",
        ordinary(&mut rt, 2, 20, &mut alloc),
    );
    s.note("ordinary ring", rt.ordinary_len());

    // Kind S on a full ring returns at once and leaves the handle where it was.
    s.note(
        "kind-S handle move on full ring",
        rt.audited_sync_handle_move(1, 501, 1, 2, true, &mut alloc),
    );
    s.text("handle 501 after refusal", handle_501(&rt));
    let waiter = rt
        .enqueue_blocking_audit_wait(1, AuditKind::FlowDenial, &mut alloc)
        .map_err(e)?;
    s.note("cancel blocking wait", rt.cancel_blocking_wait(waiter));
    s.note("ordinary ring after cancel", rt.ordinary_len());

    // Rule 3: the teardown reserve takes teardown records only.
    s.note(
        "teardown reserve offered a flow denial",
        rt.emit_teardown_audit(1, 1, AuditKind::FlowDenial, 1, &mut alloc),
    );
    s.note(
        "teardown forced finalization",
        rt.emit_teardown_audit(1, 1, AuditKind::ForcedFinalization, 1, &mut alloc),
    );
    s.note("teardown ring", rt.teardown_len());

    // Rule 3: only init restarting the measured boot chain uses the supervision reserve.
    s.note(
        "region 1 restarts blockd",
        rt.emit_supervision_restart(1, BLOCKD, &mut alloc),
    );
    s.note(
        "init spawns an ordinary service",
        rt.emit_supervision_restart(INIT, ORDINARY_SPAWN, &mut alloc),
    );
    s.note(
        "init restarts blockd",
        rt.emit_supervision_restart(INIT, BLOCKD, &mut alloc),
    );
    s.note(
        "init restarts witnessd",
        rt.emit_supervision_restart(INIT, WITNESSD, &mut alloc),
    );
    s.note("audit degraded", rt.audit_degraded());
    s.note(
        "init restarts blockd on a full reserve",
        rt.emit_supervision_restart(INIT, BLOCKD, &mut alloc),
    );
    s.text(
        "after supervision overflow",
        format!(
            "degraded={} supervision_drops={} supervision_ring={}",
            rt.audit_degraded(),
            rt.supervision_drops(),
            rt.supervision_len()
        ),
    );

    // FOS-INV-33: Warden mints no R2/R3 permit while the kernel reports audit-degraded.
    let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
    eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
        .map_err(|e| format!("{e:?}"))?;
    let recv = IndependentReceiver::new();
    eng.register_standing_grant(
        StandingGrant {
            grant_id: 1,
            family: EffectFamily::RepoPublish,
            broker_id: 9,
            session_principal: 42,
            session_id: 300,
            zone_id: 7,
            repo_scope_filter: Some(RepoRefScope::Staging),
            max_conf: 0x0F,
            forbidden_taint: 0xFF,
            policy_epoch: 11,
            principal_generation: 3,
            requires_full_coverage: true,
            max_uses: 5,
            uses_remaining: 5,
            max_bytes: SCENARIO_GRANT_MAX_BYTES,
            bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
            max_cost: 100,
            cost_remaining: 100,
            expires_ns: 20_000,
            revoked: false,
        },
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;
    let publish = |op: u8| {
        mk_warden_proposal(
            EffectFamily::RepoPublish,
            WardenEffectClass::R2,
            300,
            ResolvedTarget::RepoRef {
                repo_id: 1,
                ref_scope: RepoRefScope::Staging,
                ref_name_hash: 0x1111,
                expected_old_oid: 1,
                target_new_oid: u64::from(op),
            },
            op,
            true,
            10_000,
        )
    };
    let egress = |class: WardenEffectClass, op: u8| {
        mk_warden_proposal(
            EffectFamily::NetEgress,
            class,
            300,
            ResolvedTarget::NetEndpoint {
                pinned_addr: [10; 16],
                port: 443,
                verified_host_hash: 0x4E7,
            },
            op,
            false,
            10_000,
        )
    };
    // The first permit is minted before the drops; the stale observation is the caller's.
    s.note(
        "R2 publish before the overflow is observed",
        eng.reserve_permit_and_intent(&publish(31), 500, &mut alloc),
    );
    eng.observe_audit_degraded(rt.audit_degraded());
    s.note(
        "retry of that R2 publish while degraded",
        eng.reserve_permit_and_intent(&publish(31), 500, &mut alloc),
    );
    s.note(
        "new R2 publish while degraded",
        eng.reserve_permit_and_intent(&publish(32), 500, &mut alloc),
    );
    s.note(
        "R3 egress while degraded",
        eng.reserve_permit_and_intent(&egress(WardenEffectClass::R3, 33), 500, &mut alloc),
    );
    s.note(
        "R1 egress while degraded",
        eng.reserve_permit_and_intent(&egress(WardenEffectClass::R1, 34), 500, &mut alloc),
    );
    s.note("permits while degraded", eng.permits().len());

    // The state clears only once witnessd has drained the rings and recorded the gap.
    let d = rt.witnessd_drain_and_record_gap(false);
    s.text(
        "drain without a gap record",
        format!(
            "cleared={} degraded={}",
            d.degraded_cleared,
            rt.audit_degraded()
        ),
    );
    eng.observe_audit_degraded(rt.audit_degraded());
    s.note(
        "R2 publish before the gap is recorded",
        eng.reserve_permit_and_intent(&publish(32), 500, &mut alloc),
    );
    let d = rt.witnessd_drain_and_record_gap(true);
    s.text(
        "drain with a gap record",
        format!(
            "cleared={} degraded={} supervision_drops_recorded={}",
            d.degraded_cleared,
            rt.audit_degraded(),
            d.supervision_drops_recorded
        ),
    );
    eng.observe_audit_degraded(rt.audit_degraded());
    s.note(
        "R2 publish after the gap is recorded",
        eng.reserve_permit_and_intent(&publish(32), 500, &mut alloc),
    );

    // The label-denied move retried after drain records exactly one denial and moves nothing.
    s.note(
        "denied handle move after drain",
        rt.audited_sync_handle_move(1, 501, 1, 2, true, &mut alloc),
    );
    s.note("ordinary ring after retry", rt.ordinary_len());
    s.text("handle 501 after retry", handle_501(&rt));

    // A zone looping on denials exhausts its own allowance; its neighbour proceeds.
    let _ = rt.witnessd_drain_and_record_gap(true);
    s.note(
        "zone 1 third ordinary record",
        ordinary(&mut rt, 1, 30, &mut alloc),
    );
    s.note(
        "zone 1 past its allowance",
        rt.try_reserve_ordinary_sync(1, &mut alloc).map(|_| ()),
    );
    s.note("zone 1 tombstone", rt.zone(1).map(|z| z.tombstone_latched));
    let r2 = rt.try_reserve_ordinary_sync(2, &mut alloc);
    s.note("zone 2 after zone 1 exhausts", r2.map(|_| ()));
    if let Ok(r) = r2 {
        rt.release_reservation(r.id).map_err(e)?;
    }

    // 100 zones migrate across 128 CPUs with the consumer paused.
    let migrated = (100..200u64)
        .filter(|&zid| {
            rt.register_zone(zid, (zid % 128) as u16, 128, &mut alloc)
                .and_then(|()| rt.migrate_zone(zid, ((zid + 37) % 128) as u16))
                .is_ok()
        })
        .count();
    s.note("zones migrated", migrated);
    s.note("evidence invariants", rt.verify_invariants());
    s.note("warden invariants", eng.verify_invariants(&recv));
    Ok(())
}

/// `fos-14yn` (`§7.10`, `§31.2`, `FOS-INV-33`): telemetry overflow and a full teardown reserve
/// with the consumer stopped, then enumeration beneath a capability and cut revalidation. Records
/// each step and judges nothing; `scripts/test_nuc12_e2e.py` derives the expected cuts from the
/// region tree on its own.
fn nuc12_inspect_steps(s: &mut nuc02_steps::Steps) -> Result<(), String> {
    fn cut_text(cut: &EnumerationCut) -> String {
        let records = cut.records.as_slice();
        let objects: Vec<String> = records
            .iter()
            .map(|r| format!("{}@r{}g{}", r.object_id, r.region, r.generation))
            .collect();
        let stamps: Vec<String> = records
            .iter()
            .map(|r| format!("+{}", r.kernel_seq.wrapping_sub(cut.obs_start_seq)))
            .collect();
        format!(
            "objects={} stamps={} end=+{} witness_head={}",
            objects.join(","),
            stamps.join(","),
            cut.obs_end_seq.wrapping_sub(cut.obs_start_seq),
            cut.witness_head_at_obs
        )
    }
    let mut alloc = AllocBudget::unlimited();
    let e = |e: EvidenceError| format!("{e:?}");
    // Ordinary 2, teardown reserve 1, supervision 1, telemetry 3.
    // Tree: root 0 -> 1 -> 3 and root 0 -> 2 -> 4; regions 1 and 3 are zone 1.
    let mut rt = EvidenceRuntime::try_new(2, 1, 1, 3, &mut alloc).map_err(e)?;
    for (region, parent, zone) in [
        (0, None, 0),
        (1, Some(0), 1),
        (2, Some(0), 2),
        (3, Some(1), 1),
        (4, Some(2), 2),
    ] {
        rt.add_region_node(region, parent, zone, &mut alloc)
            .map_err(e)?;
    }
    for (handle, owner, kind) in [
        (1001, 1, ObjectKind::File),
        (1002, 3, ObjectKind::ChannelEndpoint),
        (2001, 2, ObjectKind::File),
        (2002, 4, ObjectKind::Port),
    ] {
        rt.register_handle(handle, owner, kind, &mut alloc)
            .map_err(e)?;
    }
    rt.register_zone(1, 0, 4 * AUDIT_RECORD_BYTES, &mut alloc)
        .map_err(e)?;

    // Telemetry overflow with the consumer stopped: the oldest records are overwritten and counted.
    for i in 0..8u64 {
        rt.emit_telemetry(0x7ACE, i + 1, 1, 10, 0, &mut alloc)
            .map_err(e)?;
    }
    s.note("telemetry drops", rt.telemetry_dropped_total());

    // The teardown reserve fills; teardown continues, drops are counted by kind, state latches.
    s.note(
        "teardown forced finalization",
        rt.emit_teardown_audit(1, 1, AuditKind::ForcedFinalization, 1, &mut alloc),
    );
    s.note(
        "teardown revocation on a full reserve",
        rt.emit_teardown_audit(1, 1, AuditKind::Revocation, 2, &mut alloc),
    );
    s.note(
        "second revocation on a full reserve",
        rt.emit_teardown_audit(1, 1, AuditKind::Revocation, 3, &mut alloc),
    );
    s.note("audit drops by kind", rt.audit_drops_by_kind());
    s.note("audit degraded", rt.audit_degraded());
    s.note("R2 permit gate", rt.check_permit_allowed(EffectClass::R2));
    s.note("R3 permit gate", rt.check_permit_allowed(EffectClass::R3));
    s.note("R1 permit gate", rt.check_permit_allowed(EffectClass::R1));

    // Enumeration beneath a capability: INSPECT required, never a sibling or an ancestor.
    s.note(
        "enumerate region 1 without INSPECT",
        rt.enumerate_subtree(1, false, &mut alloc).map(|_| ()),
    );
    s.note(
        "enumerate unknown region 9",
        rt.enumerate_subtree(9, true, &mut alloc).map(|_| ()),
    );
    let cut_1 = rt.enumerate_subtree(1, true, &mut alloc).map_err(e)?;
    s.text("enumerate region 1", cut_text(&cut_1));
    for (label, anchor) in [
        ("enumerate region 2", 2),
        ("enumerate leaf 3", 3),
        ("enumerate root", 0),
    ] {
        let cut = rt.enumerate_subtree(anchor, true, &mut alloc).map_err(e)?;
        s.text(label, cut_text(&cut));
    }
    s.note("oracle on region 1 cut", rt.verify_enumeration_cut(&cut_1));

    // A common cut needs revalidation: changes beneath the anchor make it stale, others do not.
    s.note(
        "revalidate region 1 cut",
        rt.revalidate_enumeration_cut(&cut_1),
    );
    s.note(
        "object 2003 enters region 4",
        rt.register_handle(2003, 4, ObjectKind::File, &mut alloc),
    );
    s.note(
        "revalidate region 1 cut after a sibling change",
        rt.revalidate_enumeration_cut(&cut_1),
    );
    s.note(
        "move 1002 from region 3 to region 1",
        rt.audited_sync_handle_move(1, 1002, 3, 1, false, &mut alloc),
    );
    s.note(
        "revalidate region 1 cut after the move",
        rt.revalidate_enumeration_cut(&cut_1),
    );
    let cut_2 = rt.enumerate_subtree(1, true, &mut alloc).map_err(e)?;
    s.text("enumerate region 1 again", cut_text(&cut_2));
    s.note(
        "object 1003 enters region 3",
        rt.register_handle(1003, 3, ObjectKind::File, &mut alloc),
    );
    s.note(
        "revalidate second cut after an object enters",
        rt.revalidate_enumeration_cut(&cut_2),
    );

    // audit-degraded clears only when witnessd drains and records the gap.
    let d = rt.witnessd_drain_and_record_gap(false);
    s.text(
        "drain without a gap record",
        format!(
            "cleared={} degraded={}",
            d.degraded_cleared,
            rt.audit_degraded()
        ),
    );
    s.note(
        "R3 permit gate before the gap is recorded",
        rt.check_permit_allowed(EffectClass::R3),
    );
    let d = rt.witnessd_drain_and_record_gap(true);
    s.text(
        "drain with a gap record",
        format!(
            "cleared={} degraded={} telemetry_gaps={} audit_drops={:?}",
            d.degraded_cleared,
            rt.audit_degraded(),
            d.telemetry_gaps_recorded,
            d.audit_drops_recorded
        ),
    );
    s.note(
        "R3 permit gate after the gap is recorded",
        rt.check_permit_allowed(EffectClass::R3),
    );
    let cut_root = rt.enumerate_subtree(0, true, &mut alloc).map_err(e)?;
    s.text("enumerate root after drain", cut_text(&cut_root));
    s.note("evidence invariants", rt.verify_invariants());
    Ok(())
}

/// `fos-5danj` (`§7.10` rule 3, `FOS-INV-33`): real regions torn down by the finalizer with the
/// evidence consumer stopped, the ordinary ring full and a teardown reserve of one record.
/// Region 0 has a spinning member and a funded foreign mapping; region 1 a guest holding a lock
/// in an unisolated server, and a mapping; region 2 a spinning member. Records each step and
/// judges nothing; `scripts/test_nuc12_e2e.py` holds the expected trace.
fn nuc12_teardown_steps(s: &mut nuc02_steps::Steps) -> Result<(), String> {
    fn region_text(fin: &FinalizerRuntime, region: usize) -> String {
        fin.region(region).map_or_else(
            |err| format!("Err({err:?})"),
            |r| {
                format!(
                    "phase={:?} protected={} spent={}",
                    r.phase, r.protected_teardown_cpu, r.teardown_spent_cpu
                )
            },
        )
    }
    fn evidence_text(ev: &EvidenceRuntime) -> String {
        format!(
            "ring={} td={} degraded={} drops={:?}",
            ev.ordinary_len(),
            ev.teardown_len(),
            ev.audit_degraded(),
            ev.audit_drops_by_kind()
        )
    }
    fn finalize(
        ev: &mut EvidenceRuntime,
        fin: &mut FinalizerRuntime,
        region: usize,
        alloc: &mut AllocBudget,
    ) -> String {
        match ev.finalize_region(fin, 1, region, alloc) {
            Ok(close) => format!(
                "members={} guests={} mappings={} faulted={} dropped={}",
                close.report.members_terminated,
                close.report.guests_detached,
                close.report.foreign_mappings_retired,
                close.report.server_faulted,
                close.records_dropped
            ),
            Err(err) => format!("Err({err:?})"),
        }
    }
    let mut alloc = AllocBudget::unlimited();
    let e = |e: EvidenceError| format!("{e:?}");
    let f = |e: FinalizerError| format!("{e:?}");
    let mut ev = EvidenceRuntime::try_new(1, 1, 1, 1, &mut alloc).map_err(e)?;
    ev.add_region_node(0, None, 1, &mut alloc).map_err(e)?;
    ev.register_zone(1, 0, 4 * AUDIT_RECORD_BYTES, &mut alloc)
        .map_err(e)?;
    let mut fin = FinalizerRuntime::new();
    for _ in 0..3 {
        fin.create_region(100, 10, &mut alloc).map_err(f)?;
    }
    fin.add_member(1, 0, false, 16, &mut alloc).map_err(f)?;
    fin.register_foreign_mapping(70, 0, &mut alloc).map_err(f)?;
    fin.add_guest(
        300,
        1,
        99,
        false,
        false,
        GuestPhase::HoldingLock,
        true,
        10,
        12,
        &mut alloc,
    )
    .map_err(f)?;
    fin.register_foreign_mapping(71, 1, &mut alloc).map_err(f)?;
    fin.add_member(2, 2, false, 8, &mut alloc).map_err(f)?;

    let slot = ev.try_reserve_ordinary_sync(1, &mut alloc).map_err(e)?;
    ev.commit_ordinary_audit(slot.id, 0, AuditKind::FlowDenial, 0, &mut alloc)
        .map_err(e)?;
    s.note(
        "ordinary reservation with the ring full",
        ev.try_reserve_ordinary_sync(1, &mut alloc).map(|_| ()),
    );
    s.text(
        "finalize region 0 before it is cancelled",
        finalize(&mut ev, &mut fin, 0, &mut alloc),
    );
    s.text(
        "evidence after the refused finalization",
        evidence_text(&ev),
    );
    for region in 0..3 {
        fin.cancel_region(region, CancelKind::User).map_err(f)?;
    }
    s.text("region 0 cancelled", region_text(&fin, 0));
    s.text(
        "finalize region 0",
        finalize(&mut ev, &mut fin, 0, &mut alloc),
    );
    s.text("region 0 after teardown", region_text(&fin, 0));
    s.note(
        "R2 permit with the reserve full and nothing lost",
        ev.check_permit_allowed(EffectClass::R2),
    );
    s.text("region 1 cancelled", region_text(&fin, 1));
    s.text(
        "finalize region 1 with the reserve full",
        finalize(&mut ev, &mut fin, 1, &mut alloc),
    );
    s.text("region 1 after teardown", region_text(&fin, 1));
    s.text("evidence after region 1", evidence_text(&ev));
    s.text(
        "finalize region 1 again",
        finalize(&mut ev, &mut fin, 1, &mut alloc),
    );
    s.text("evidence after the repeat", evidence_text(&ev));
    s.note(
        "R2 permit after the loss",
        ev.check_permit_allowed(EffectClass::R2),
    );
    let drain = ev.witnessd_drain_and_record_gap(false);
    s.text(
        "drain without a gap record",
        format!("cleared={} {}", drain.degraded_cleared, evidence_text(&ev)),
    );
    s.text(
        "finalize region 2 while degraded",
        finalize(&mut ev, &mut fin, 2, &mut alloc),
    );
    s.text("region 2 after teardown", region_text(&fin, 2));
    s.note(
        "R2 permit before the gap is recorded",
        ev.check_permit_allowed(EffectClass::R2),
    );
    let drain = ev.witnessd_drain_and_record_gap(true);
    s.text(
        "drain recording the gap",
        format!(
            "cleared={} recorded={:?} {}",
            drain.degraded_cleared,
            drain.audit_drops_recorded,
            evidence_text(&ev)
        ),
    );
    s.note(
        "R2 permit after the gap is recorded",
        ev.check_permit_allowed(EffectClass::R2),
    );
    s.note("finalizer invariants", fin.verify_invariants());
    s.note("evidence invariants", ev.verify_invariants());
    Ok(())
}

/// `fos-gkmu6` (`§7.10` Tracing): per-CPU static tracepoint rings of 3 records on 2 CPUs,
/// enabled for a region's subtree by a holder of `INSPECT`. Tree: 0 -> 1 -> 3 and 0 -> 2.
/// Records each step and judges nothing; `scripts/test_nuc12_e2e.py` holds the expected trace.
fn nuc12_trace_steps(s: &mut nuc02_steps::Steps) -> Result<(), String> {
    fn drain_text(rt: &mut EvidenceRuntime, cpu: u16, alloc: &mut AllocBudget) -> String {
        match rt.drain_trace_ring(cpu, alloc) {
            Ok(drain) => format!(
                "gap={} records=[{}]",
                drain.overwritten,
                drain
                    .records
                    .as_slice()
                    .iter()
                    .map(|r| format!("{}@r{}:{:?}:{}", r.cpu_seq, r.region, r.point, r.arg))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Err(err) => format!("Err({err:?})"),
        }
    }
    let mut alloc = AllocBudget::unlimited();
    let e = |e: EvidenceError| format!("{e:?}");
    let mut rt = EvidenceRuntime::try_new(2, 1, 1, 2, &mut alloc).map_err(e)?;
    for (region, parent, zone) in [
        (0, None, 0),
        (1, Some(0), 1),
        (2, Some(0), 2),
        (3, Some(1), 1),
    ] {
        rt.add_region_node(region, parent, zone, &mut alloc)
            .map_err(e)?;
    }
    rt.register_zone(1, 0, 2 * AUDIT_RECORD_BYTES, &mut alloc)
        .map_err(e)?;
    let inspect = Rights::INSPECT;
    let traced = Tracepoint::Schedule.bit()
        | Tracepoint::SyscallEntry.bit()
        | Tracepoint::SyscallExit.bit()
        | Tracepoint::Ipc.bit();

    s.note(
        "trace before tracing is configured",
        rt.trace(0, 1, Tracepoint::Schedule, 0, &mut alloc),
    );
    s.note(
        "enable before tracing is configured",
        rt.enable_tracepoints(1, inspect, Tracepoint::ALL, &mut alloc),
    );
    s.note(
        "configure zero CPUs",
        rt.configure_tracing(0, 3, &mut alloc),
    );
    s.note(
        "configure 2 CPUs of 3 records",
        rt.configure_tracing(2, 3, &mut alloc),
    );
    s.note("configure again", rt.configure_tracing(2, 3, &mut alloc));
    s.note(
        "enable region 1 holding READ only",
        rt.enable_tracepoints(1, Rights::READ, Tracepoint::ALL, &mut alloc),
    );
    s.note(
        "enable unknown region 9",
        rt.enable_tracepoints(9, inspect, Tracepoint::ALL, &mut alloc),
    );
    s.note(
        "enable an undefined tracepoint bit",
        rt.enable_tracepoints(1, inspect, 1 << Tracepoint::COUNT, &mut alloc),
    );
    s.note(
        "enable schedule, syscalls and IPC on region 1",
        rt.enable_tracepoints(1, inspect, traced, &mut alloc),
    );
    s.note(
        "schedule in region 1 on CPU 0",
        rt.trace(0, 1, Tracepoint::Schedule, 10, &mut alloc),
    );
    s.note(
        "syscall entry in child region 3 on CPU 0",
        rt.trace(0, 3, Tracepoint::SyscallEntry, 11, &mut alloc),
    );
    s.note(
        "fault in region 1, not enabled",
        rt.trace(0, 1, Tracepoint::Fault, 12, &mut alloc),
    );
    s.note(
        "schedule in sibling region 2",
        rt.trace(0, 2, Tracepoint::Schedule, 13, &mut alloc),
    );
    s.note(
        "schedule in parent region 0",
        rt.trace(0, 0, Tracepoint::Schedule, 14, &mut alloc),
    );
    s.note(
        "IPC on CPU 2, which does not exist",
        rt.trace(2, 1, Tracepoint::Ipc, 15, &mut alloc),
    );
    let exits: Vec<_> = (0..6)
        .map(|arg| rt.trace(1, 3, Tracepoint::SyscallExit, arg, &mut alloc))
        .collect();
    s.note("six syscall exits in region 3 on CPU 1", exits);
    let zone = rt.zone(1).map_err(e)?;
    s.text(
        "audit state after tracing",
        format!(
            "zone1={}/{} ring={} td={} sup={} degraded={}",
            zone.bytes_used_pending / AUDIT_RECORD_BYTES,
            zone.pending_ordinary_slots,
            rt.ordinary_len(),
            rt.teardown_len(),
            rt.supervision_len(),
            rt.audit_degraded()
        ),
    );
    s.note("invariants with CPU 1 overwritten", rt.verify_invariants());
    s.text("drain CPU 1", drain_text(&mut rt, 1, &mut alloc));
    s.text("drain CPU 1 again", drain_text(&mut rt, 1, &mut alloc));
    s.text("drain CPU 0", drain_text(&mut rt, 0, &mut alloc));
    s.note(
        "enable fault on child region 3",
        rt.enable_tracepoints(3, inspect, Tracepoint::Fault.bit(), &mut alloc),
    );
    s.note(
        "fault in region 3",
        rt.trace(0, 3, Tracepoint::Fault, 20, &mut alloc),
    );
    s.note(
        "fault in parent region 1",
        rt.trace(0, 1, Tracepoint::Fault, 21, &mut alloc),
    );
    s.note(
        "disable region 1",
        rt.enable_tracepoints(1, inspect, 0, &mut alloc),
    );
    s.note(
        "schedule in region 3 after disabling region 1",
        rt.trace(0, 3, Tracepoint::Schedule, 22, &mut alloc),
    );
    s.note(
        "fault in region 3, still enabled there",
        rt.trace(0, 3, Tracepoint::Fault, 23, &mut alloc),
    );
    s.text(
        "drain CPU 0 after the changes",
        drain_text(&mut rt, 0, &mut alloc),
    );
    s.text("drain CPU 9", drain_text(&mut rt, 9, &mut alloc));
    s.note("evidence invariants", rt.verify_invariants());
    Ok(())
}

/// `fos-vlfai`: applies a seeded operation order to the evidence fixture and records, after each
/// operation, its result and the whole observable state. Judges nothing; `scripts/test_nuc12_e2e.py`
/// derives each expected state from its own model of §7.10 and names the first bad owner,
/// generation or balance. Fixture: ordinary 3, teardown 1, supervision 1, telemetry 2; init is
/// region 0 bound to blockd and witnessd; regions 1 and 3 (child of 1) are zone 1, region 2 is
/// zone 2, both zones on CPU 0 funded for three records; handle 501 in region 1, 502 in region 2.
fn nuc12_explore(s: &mut nuc02_steps::Steps, ops: &[String]) -> Result<(), String> {
    const BLOCKD: u64 = 0xB10C;
    const WITNESSD: u64 = 0x317E;
    let mut alloc = AllocBudget::unlimited();
    let e = |e: EvidenceError| format!("{e:?}");
    let mut rt = EvidenceRuntime::try_new(3, 1, 1, 2, &mut alloc).map_err(e)?;
    for (region, parent, zone) in [
        (0, None, 0),
        (1, Some(0), 1),
        (2, Some(0), 2),
        (3, Some(1), 1),
    ] {
        rt.add_region_node(region, parent, zone, &mut alloc)
            .map_err(e)?;
    }
    for zone in [1, 2] {
        rt.register_zone(zone, 0, 3 * AUDIT_RECORD_BYTES, &mut alloc)
            .map_err(e)?;
    }
    rt.register_handle(501, 1, ObjectKind::File, &mut alloc)
        .map_err(e)?;
    rt.register_handle(502, 2, ObjectKind::File, &mut alloc)
        .map_err(e)?;
    rt.bind_supervision(0, &[BLOCKD, WITNESSD], &mut alloc)
        .map_err(e)?;
    let zone_of = |region: usize| if region == 2 { 2u64 } else { 1u64 };
    let mut pending: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for op in ops {
        let zone = op
            .get(1..2)
            .and_then(|z| z.parse::<usize>().ok())
            .filter(|z| *z == 1 || *z == 2);
        let result = match (op.get(..1).unwrap_or(""), zone) {
            ("R", Some(z)) => match rt.try_reserve_ordinary_sync(z as u64, &mut alloc) {
                Ok(r) => {
                    pending[z].push(r.id);
                    "Ok(())".to_string()
                }
                Err(err) => format!("Err({err:?})"),
            },
            ("C", Some(z)) if !pending[z].is_empty() => {
                let id = pending[z].remove(0);
                format!(
                    "{:?}",
                    rt.commit_ordinary_audit(id, z, AuditKind::FlowDenial, 0, &mut alloc)
                        .map(|_| ())
                )
            }
            ("L", Some(z)) if !pending[z].is_empty() => {
                let id = pending[z].remove(0);
                format!("{:?}", rt.release_reservation(id))
            }
            ("C" | "L", Some(_)) => "no reservation".to_string(),
            ("M", _) => {
                let handle: u64 = op
                    .get(1..4)
                    .and_then(|h| h.parse().ok())
                    .ok_or("bad handle")?;
                let deny = op.ends_with('d');
                let from = rt.handle(handle).ok_or("missing handle")?.owner_region;
                let to = if zone_of(from) == 1 { 2 } else { 3 };
                format!(
                    "{:?}",
                    rt.audited_sync_handle_move(zone_of(from), handle, from, to, deny, &mut alloc)
                )
            }
            ("T", _) => {
                let kind = match op.as_str() {
                    "TF" => AuditKind::ForcedFinalization,
                    "TR" => AuditKind::Revocation,
                    _ => AuditKind::FlowDenial,
                };
                format!("{:?}", rt.emit_teardown_audit(1, 1, kind, 0, &mut alloc))
            }
            ("S", _) => {
                let (region, service) = match op.as_str() {
                    "Sb" => (0, BLOCKD),
                    "Sw" => (0, WITNESSD),
                    "S1" => (1, BLOCKD),
                    _ => (0, 0x5EA7),
                };
                format!(
                    "{:?}",
                    rt.emit_supervision_restart(region, service, &mut alloc)
                )
            }
            ("W", Some(z)) => {
                let waiter = rt
                    .enqueue_blocking_audit_wait(z as u64, AuditKind::FlowDenial, &mut alloc)
                    .map_err(e)?;
                format!("{:?}", rt.cancel_blocking_wait(waiter))
            }
            ("D", _) => format!(
                "cleared={}",
                rt.witnessd_drain_and_record_gap(op == "D1")
                    .degraded_cleared
            ),
            ("P", _) => format!("{:?}", rt.check_permit_allowed(EffectClass::R2)),
            ("E", _) => {
                let anchor = op
                    .get(1..)
                    .and_then(|a| a.parse().ok())
                    .ok_or("bad anchor")?;
                match rt.enumerate_subtree(anchor, true, &mut alloc) {
                    Ok(cut) => cut
                        .records
                        .as_slice()
                        .iter()
                        .map(|r| format!("{}@r{}g{}", r.object_id, r.region, r.generation))
                        .collect::<Vec<_>>()
                        .join(","),
                    Err(err) => format!("Err({err:?})"),
                }
            }
            _ => return Err(format!("unknown op `{op}`")),
        };
        let zones = [1u64, 2].map(|z| {
            rt.zone(z).map_or_else(
                |err| format!("{err:?}"),
                |a| {
                    format!(
                        "{}/{}/{}",
                        a.bytes_used_pending / AUDIT_RECORD_BYTES,
                        a.pending_ordinary_slots,
                        u8::from(a.tombstone_latched)
                    )
                },
            )
        });
        let handles = [501u64, 502].map(|h| {
            rt.handle(h).map_or_else(
                || "missing".to_string(),
                |x| format!("r{}g{}", x.owner_region, x.generation),
            )
        });
        s.text(
            op,
            format!(
                "{result} | ring={} td={} sup={} deg={} drops={:?} supdrops={} z1={} z2={} h501={} h502={} wh={}",
                rt.ordinary_len(),
                rt.teardown_len(),
                rt.supervision_len(),
                u8::from(rt.audit_degraded()),
                rt.audit_drops_by_kind(),
                rt.supervision_drops(),
                zones[0],
                zones[1],
                handles[0],
                handles[1],
                rt.witness_head(),
            ),
        );
    }
    s.note("evidence invariants", rt.verify_invariants());
    Ok(())
}

fn cmd_sec02(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let root_caps = [
        ZoneCapGrant {
            object_id: 10,
            rights: Rights::READ.union(Rights::WRITE),
            path_hash: 0x1111,
            standing_grant: false,
            network: NetworkCapKind::None,
        },
        ZoneCapGrant {
            object_id: 20,
            rights: Rights::READ,
            path_hash: 0x2222,
            standing_grant: true,
            network: NetworkCapKind::None,
        },
    ];
    let root_budget = Budget {
        cost: 1000,
        cpu: 5000,
        traffic: Traffic::ZERO,
        memory_guarantee: 256,
        memory_limit: 512,
        priority_ceiling: 2,
        deadline: 10_000,
    };
    let root_clear = LabelSet::new(0x000F, 0x00FF, 0x000F, 0x000F);
    let root_init = LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001);
    let mut zm = ZoneManager::try_new_root(
        ROOT_REGION,
        1,
        &root_caps,
        root_budget,
        root_clear,
        root_init,
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;

    match case_id {
        "fos-gu1g-reject-capability-outside-parent-preserve-balance" => {
            let outside_caps = [ZoneCapGrant {
                object_id: 99, // NOT in parent descriptor!
                rights: Rights::READ,
                path_hash: 0x9999,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let wider_rights_caps = [ZoneCapGrant {
                object_id: 20,
                rights: Rights::READ.union(Rights::WRITE), // parent only has READ!
                path_hash: 0x2222,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let child_budget = Budget {
                cost: 300,
                cpu: 1200,
                traffic: Traffic::ZERO,
                memory_guarantee: 64,
                memory_limit: 256,
                priority_ceiling: 4,
                deadline: 8000,
            };
            let base_spec = ChildZoneSpec {
                name_hash: 0xA001,
                template_hash: 0x7001,
                owner_principal: 2,
                personality: Personality::Native,
                role: ZoneRole::AgentHarness,
                depot_image_digest: 0xD001,
                capabilities: &outside_caps,
                budget: child_budget,
                clearance: LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                initial_label: root_init,
                allow_zone_create: true,
                allow_egress: true,
                mediation_level: 1,
            };
            let before_cost = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?.free_cost;
            let before_cpu = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?.free_cpu;
            let before_zones = zm.zone_count();

            if zm.create_child_zone(ZoneId(0), &base_spec, &mut alloc)
                != Err(ZoneError::CapabilityExceedsParent)
                || zm.create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        capabilities: &wider_rights_caps,
                        ..base_spec.clone()
                    },
                    &mut alloc,
                ) != Err(ZoneError::CapabilityExceedsParent)
            {
                return Err("out-of-parent capability or rights escalation was not refused".into());
            }
            // Verify parent funded balance & zone count are 100% preserved!
            let p_after = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?;
            if p_after.free_cost != before_cost
                || p_after.free_cpu != before_cpu
                || zm.zone_count() != before_zones
            {
                return Err("failed child creation altered parent funded balance".into());
            }

            // Attenuated child succeeds, carves exact budget, and emits Witness record!
            let atten_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ, // strictly attenuated from READ|WRITE!
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let child_id = zm
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        capabilities: &atten_caps,
                        ..base_spec
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            zm.bump_policy_epoch(child_id, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?.free_cost != 700
                || zm.witness_log().len() != 3
                || zm.witness_log()[2].event_kind != ZoneEventKind::DescriptorUpdated
            {
                return Err("attenuated child carve or Witness descriptor log mismatch".into());
            }
            zm.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gu1g\",\"case\":\"{case_id}\",\"outside_cap_refused\":true,\"parent_balance_preserved\":true,\"witness_events\":{}}}",
                zm.witness_log().len()
            );
            Ok(())
        }
        "fos-4gf0-refuse-clearance-elevation-and-sibling-close-isolation" => {
            let valid_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ,
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let sib_budget = Budget {
                cost: 250,
                cpu: 1000,
                traffic: Traffic::ZERO,
                memory_guarantee: 64,
                memory_limit: 256,
                priority_ceiling: 4,
                deadline: 8000,
            };
            // 1. Request clearance ABOVE parent's ceiling (0x001F > 0x000F) -> REFUSED!
            let elev_spec = ChildZoneSpec {
                name_hash: 0xB001,
                template_hash: 0x7002,
                owner_principal: 3,
                personality: Personality::Native,
                role: ZoneRole::Helper,
                depot_image_digest: 0xD002,
                capabilities: &valid_caps,
                budget: sib_budget,
                clearance: LabelSet::new(0x001F, 0x00FF, 0x000F, 0x000F),
                initial_label: root_init,
                allow_zone_create: false,
                allow_egress: true,
                mediation_level: 1,
            };
            if zm.create_child_zone(ZoneId(0), &elev_spec, &mut alloc)
                != Err(ZoneError::ClearanceExceedsParent)
            {
                return Err("clearance elevation above parent ceiling was not refused".into());
            }

            // 2. Create two funded sibling zones A and B; open an obligation on B, spend partial budget on A!
            let ok_spec = ChildZoneSpec {
                clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                ..elev_spec
            };
            let sib_a = zm
                .create_child_zone(ZoneId(0), &ok_spec, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sib_b = zm
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0xB002,
                        ..ok_spec
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            zm.spend_zone_budget(sib_a, 80, 300)
                .map_err(|e| format!("{e:?}"))?;
            zm.spend_zone_budget(sib_b, 40, 100)
                .map_err(|e| format!("{e:?}"))?;
            zm.open_obligation(sib_b).map_err(|e| format!("{e:?}"))?;
            // Closing sib_b with live obligation MUST fail!
            if zm.close_zone(sib_b, &mut alloc) != Err(ZoneError::PendingObligationsRemain) {
                return Err("zone closed with pending obligation".into());
            }

            // 3. Close funded sibling A -> refunds 170 cost & 700 cpu to root, charges 80 cost & 300 cpu;
            //    sibling B retains exact balance (210 free, 40 spent) & 1 pending obligation!
            zm.close_zone(sib_a, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p_now = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?;
            let b_now = zm.zone(sib_b).map_err(|e| format!("{e:?}"))?;
            if p_now.free_cost != 670
                || p_now.spent_cost != 80
                || b_now.free_cost != 210
                || b_now.spent_cost != 40
                || b_now.pending_obligations != 1
            {
                return Err("sibling close violated parent refund or sibling isolation".into());
            }
            zm.verify_invariants().map_err(|e| format!("{e:?}"))?;

            // 4. Negative control: seeded clearance corruption MUST be caught by monotonicity oracle!
            zm.corrupt_child_clearance_for_test(
                sib_b,
                LabelSet::new(0x00FF, 0x00FF, 0x00FF, 0x00FF),
            )
            .map_err(|e| format!("{e:?}"))?;
            if zm.verify_invariants()
                != Err(ZoneError::InvariantViolation(
                    "child clearance exceeds parent ceiling",
                ))
            {
                return Err("monotonicity oracle missed seeded clearance elevation".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-4gf0\",\"case\":\"{case_id}\",\"elevation_refused\":true,\"sibling_budget_intact\":true,\"sibling_obligations\":1,\"seeded_fault_caught\":true}}"
            );
            Ok(())
        }
        "fos-gu1g-reject-standing-grant-escalation-and-oom-rollback" => {
            // 1. Parent cap 10 has standing_grant=false; child requesting standing_grant=true MUST fail!
            let escalated_standing = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ,
                path_hash: 0x1111,
                standing_grant: true,
                network: NetworkCapKind::None,
            }];
            let ok_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ.union(Rights::WRITE),
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let sub_budget = Budget {
                cost: 200,
                cpu: 800,
                traffic: Traffic::ZERO,
                memory_guarantee: 32,
                memory_limit: 128,
                priority_ceiling: 3,
                deadline: 8000,
            };
            let base = ChildZoneSpec {
                name_hash: 0xC001,
                template_hash: 0x7003,
                owner_principal: 4,
                personality: Personality::Native,
                role: ZoneRole::AgentHarness,
                depot_image_digest: 0xD003,
                capabilities: &escalated_standing,
                budget: sub_budget,
                clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                initial_label: root_init,
                allow_zone_create: true,
                allow_egress: true,
                mediation_level: 2,
            };
            if zm.create_child_zone(ZoneId(0), &base, &mut alloc)
                != Err(ZoneError::CapabilityExceedsParent)
            {
                return Err("standing_grant escalation was not refused".into());
            }
            // 2. Valid harness at mediation_level=2 cannot spawn child claiming stronger level=1 or 0.
            let harness = zm
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        capabilities: &ok_caps,
                        ..base.clone()
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let child_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ,
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let exec_spec = ChildZoneSpec {
                name_hash: 0xC002,
                role: ZoneRole::AgentExec,
                capabilities: &child_caps,
                budget: Budget {
                    cost: 50,
                    cpu: 200,
                    traffic: Traffic::ZERO,
                    memory_guarantee: 16,
                    memory_limit: 64,
                    priority_ceiling: 4,
                    deadline: 5000,
                },
                allow_zone_create: false,
                mediation_level: 1, // stronger than harness's level 2 -> MUST fail!
                ..base.clone()
            };
            if zm.create_child_zone(harness, &exec_spec, &mut alloc)
                != Err(ZoneError::MediationLevelInvalid)
            {
                return Err("child mediation elevation beyond parent was not refused".into());
            }
            let exec_id = zm
                .create_child_zone(
                    harness,
                    &ChildZoneSpec {
                        mediation_level: 2,
                        ..exec_spec
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // 3. Attenuating harness to drop cap 10 while open exec_id holds it MUST fail!
            if zm.attenuate_zone_capabilities(harness, &[], 2, &mut alloc)
                != Err(ZoneError::LiveChildZonesRemain)
            {
                return Err(
                    "parent attenuation dropped capability still held by open child".into(),
                );
            }
            // Narrowing harness from READ|WRITE to READ (still covering exec_id) succeeds + logs Witness!
            zm.attenuate_zone_capabilities(harness, &child_caps, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // 4. Exhausted AllocBudget at EVERY allocation site during child creation rolls back
            //    with zero balance, zone count, or Witness drift!
            let before_cost = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?.free_cost;
            let before_zones = zm.zone_count();
            let before_witness = zm.witness_log().len();
            let oom_spec = ChildZoneSpec {
                name_hash: 0xC003,
                capabilities: &child_caps,
                ..base
            };
            let mut saw_oom = false;
            for nth in 1..=4usize {
                let mut oom_alloc = AllocBudget::fail_on(nth);
                match zm.create_child_zone(ZoneId(0), &oom_spec, &mut oom_alloc) {
                    Err(ZoneError::OutOfMemory) => {
                        saw_oom = true;
                        let p_now = zm.zone(ZoneId(0)).map_err(|e| format!("{e:?}"))?;
                        if p_now.free_cost != before_cost
                            || zm.zone_count() != before_zones
                            || zm.witness_log().len() != before_witness
                        {
                            return Err(format!(
                                "OOM at alloc #{nth} leaked parent balance, zone, or Witness entry"
                            ));
                        }
                        zm.verify_invariants().map_err(|e| format!("{e:?}"))?;
                    }
                    Ok(extra) => {
                        zm.close_zone(extra, &mut alloc)
                            .map_err(|e| format!("{e:?}"))?;
                        break;
                    }
                    Err(other) => {
                        return Err(format!("unexpected error on OOM sweep #{nth}: {other:?}"));
                    }
                }
            }
            if !saw_oom {
                return Err("OOM sweep did not trigger OutOfMemory".into());
            }
            zm.close_zone(exec_id, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            zm.close_zone(harness, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            zm.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gu1g\",\"case\":\"{case_id}\",\"standing_grant_refused\":true,\"mediation_refused\":true,\"attenuation_audited\":true,\"oom_rolled_back\":true,\"witness_events\":{}}}",
                zm.witness_log().len()
            );
            Ok(())
        }
        "fos-qiva4-race-limit-change-before-transfer-commit-exact-release" => {
            let root_limits = ZoneLimits::default_root();
            let caps_all = [
                ZoneCapGrant {
                    object_id: 10,
                    rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    path_hash: 0x1111,
                    standing_grant: false,
                    network: NetworkCapKind::None,
                },
                ZoneCapGrant {
                    object_id: 20,
                    rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    path_hash: 0x2222,
                    standing_grant: false,
                    network: NetworkCapKind::None,
                },
            ];
            let mut plane = NativeZonePlane::try_new_root(
                ROOT_REGION,
                1,
                &caps_all,
                root_budget,
                root_clear,
                root_init,
                root_limits,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            let zone_budget = Budget {
                cost: 200,
                cpu: 400,
                traffic: Traffic::ZERO,
                memory_guarantee: 4,
                memory_limit: 16,
                priority_ceiling: 3,
                deadline: 8000,
            };
            let src = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5101,
                        template_hash: 0x7101,
                        owner_principal: 10,
                        personality: Personality::Native,
                        role: ZoneRole::Developer,
                        depot_image_digest: 0xD101,
                        capabilities: &caps_all,
                        budget: zone_budget,
                        clearance: root_clear,
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 4,
                        max_children: 0,
                        executable_policy: ExecutablePolicy::SignedDepot,
                        autonomy_grades: AutonomyGrades::FULL,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // Vector 1: Limit lowers max_descriptors 1 -> 0 while transfer reservation is pending!
            let dst1 = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5102,
                        template_hash: 0x7102,
                        owner_principal: 11,
                        personality: Personality::Native,
                        role: ZoneRole::AgentHarness,
                        depot_image_digest: 0xD102,
                        capabilities: &caps_all,
                        budget: zone_budget,
                        clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 1,
                        max_children: 4,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let obj_label = LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007);
            let h1 = plane
                .create_zone_descriptor(
                    src,
                    10,
                    0x1111,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    obj_label,
                    false,
                    0x4242,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let src_cost_before = plane
                .zones()
                .zone(src)
                .map_err(|e| format!("{e:?}"))?
                .free_cost;
            let src_cpu_before = plane
                .zones()
                .zone(src)
                .map_err(|e| format!("{e:?}"))?
                .free_cpu;
            let req1 = DescriptorTransferRequest {
                src,
                dst: dst1,
                src_handle: h1,
                requested_rights: Rights::READ.union(Rights::WRITE),
                standing_grant: false,
                transfer_cost: 25,
                transfer_cpu: 40,
            };
            let upd1 = ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: Some(0),
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: None,
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: None,
            };
            let race1 = plane
                .race_transfer_and_limit_change(
                    &req1,
                    &upd1,
                    RaceOrder::LimitChangeBeforeTransferCommit,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if race1.limit_result != Ok(())
                || race1.transfer_result != Err(ZoneError::DescriptorLimitExceeded)
                || race1.sink_after.occupied_handles != 0
                || race1.sink_after.reserved_descriptors != 0
                || race1.sink_after.policy_epoch != 2
                || race1.witness_events_added < 2
            {
                return Err(format!("max_descriptors race mismatch: {race1:?}"));
            }
            let src_after = plane.zones().zone(src).map_err(|e| format!("{e:?}"))?;
            if src_after.free_cost != src_cost_before
                || src_after.free_cpu != src_cpu_before
                || src_after.reserved_cost != 0
                || src_after.reserved_cpu != 0
                || src_after.pending_obligations != 0
            {
                return Err(
                    "failed reservation did not release 100% of source budget/obligations".into(),
                );
            }
            // Single linearized decision: re-committing or re-aborting reservation 0 MUST fail closed!
            if plane.commit_descriptor_transfer(
                fos_nucleus_region::zone::PendingTransferId(0),
                &mut alloc,
            ) != Err(ZoneError::InvalidReservation)
            {
                return Err("double-commit on aborted reservation was not refused".into());
            }

            // Vector 2: Limit narrows capabilities READ|WRITE -> READ while READ|WRITE transfer is pending,
            // then matched permitted READ-only control SUCCEEDS on independent sink!
            let dst2 = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5103,
                        template_hash: 0x7103,
                        owner_principal: 12,
                        personality: Personality::Native,
                        role: ZoneRole::AgentHarness,
                        depot_image_digest: 0xD103,
                        capabilities: &caps_all,
                        budget: zone_budget,
                        clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 2,
                        max_children: 4,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let ro_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ,
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let race2 = plane
                .race_transfer_and_limit_change(
                    &DescriptorTransferRequest { dst: dst2, ..req1 },
                    &ZoneLimitUpdate {
                        new_epoch: 2,
                        max_descriptors: None,
                        max_children: None,
                        memory_limit: None,
                        clearance: None,
                        capabilities: Some(&ro_caps),
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    RaceOrder::LimitChangeBeforeTransferCommit,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if race2.limit_result != Ok(())
                || race2.transfer_result != Err(ZoneError::CapabilityExceedsParent)
                || race2.sink_after.occupied_handles != 0
                || race2.sink_after.reserved_descriptors != 0
            {
                return Err(format!("capability-narrowing race mismatch: {race2:?}"));
            }
            // Matched permitted control at new epoch with READ-only attenuated rights!
            let rid_ok = plane
                .begin_descriptor_transfer(
                    &DescriptorTransferRequest {
                        src,
                        dst: dst2,
                        src_handle: h1,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 15,
                        transfer_cpu: 20,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h_delivered = plane
                .commit_descriptor_transfer(rid_ok, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let obs_ok = plane
                .observe_zone_sink(dst2)
                .map_err(|e| format!("{e:?}"))?;
            if obs_ok.occupied_handles != 1
                || obs_ok.rights_union_bits != Rights::READ.bits()
                || obs_ok.any_handle_exceeds_policy
                || obs_ok.reserved_descriptors != 0
            {
                return Err(format!(
                    "matched permitted transfer sink mismatch: {obs_ok:?}"
                ));
            }

            // Vector 3: Clearance tightening & memory_limit tightening & unrelated stale-epoch bump!
            let h2 = plane
                .create_zone_descriptor(
                    src,
                    20,
                    0x2222,
                    Rights::READ.union(Rights::TRANSFER),
                    obj_label,
                    false,
                    0x9999,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let dst3 = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5104,
                        template_hash: 0x7104,
                        owner_principal: 13,
                        personality: Personality::Native,
                        role: ZoneRole::Helper,
                        depot_image_digest: 0xD104,
                        capabilities: &caps_all,
                        budget: Budget {
                            memory_guarantee: 0,
                            memory_limit: 4,
                            ..zone_budget
                        },
                        clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 2,
                        max_children: 4,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::READONLY,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // 3a. Unrelated limit change (max_children 4 -> 2) bumps epoch -> StalePolicyEpoch!
            let race_stale = plane
                .race_transfer_and_limit_change(
                    &DescriptorTransferRequest {
                        src,
                        dst: dst3,
                        src_handle: h2,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 10,
                        transfer_cpu: 10,
                    },
                    &ZoneLimitUpdate {
                        new_epoch: 2,
                        max_descriptors: None,
                        max_children: Some(2),
                        memory_limit: None,
                        clearance: None,
                        capabilities: None,
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    RaceOrder::LimitChangeBeforeTransferCommit,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // 3b. Memory limit tightened to 0 while transfer is pending -> BudgetExceedsParent!
            let race_mem = plane
                .race_transfer_and_limit_change(
                    &DescriptorTransferRequest {
                        src,
                        dst: dst3,
                        src_handle: h2,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 10,
                        transfer_cpu: 10,
                    },
                    &ZoneLimitUpdate {
                        new_epoch: 3,
                        max_descriptors: None,
                        max_children: None,
                        memory_limit: Some(0),
                        clearance: None,
                        capabilities: None,
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    RaceOrder::LimitChangeBeforeTransferCommit,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // 3c. Fresh dst4: clearance tightened below obj_label while transfer is pending
            //     -> ClearanceExceedsParent (isolated from dst3's zero memory_limit)!
            let dst4 = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5105,
                        template_hash: 0x7105,
                        owner_principal: 14,
                        personality: Personality::Native,
                        role: ZoneRole::Helper,
                        depot_image_digest: 0xD105,
                        capabilities: &caps_all,
                        budget: Budget {
                            memory_guarantee: 0,
                            memory_limit: 4,
                            ..zone_budget
                        },
                        clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 2,
                        max_children: 4,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::READONLY,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let race_clr = plane
                .race_transfer_and_limit_change(
                    &DescriptorTransferRequest {
                        src,
                        dst: dst4,
                        src_handle: h2,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 10,
                        transfer_cpu: 10,
                    },
                    &ZoneLimitUpdate {
                        new_epoch: 2,
                        max_descriptors: None,
                        max_children: None,
                        memory_limit: None,
                        clearance: Some(LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003)),
                        capabilities: None,
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    RaceOrder::LimitChangeBeforeTransferCommit,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Subsequent transfer attempt into memory_limit=0 dst3 MUST fail fast at Phase 1!
            if plane.begin_descriptor_transfer(
                &DescriptorTransferRequest {
                    src,
                    dst: dst3,
                    src_handle: h2,
                    requested_rights: Rights::READ,
                    standing_grant: false,
                    transfer_cost: 10,
                    transfer_cpu: 10,
                },
                &mut alloc,
            ) != Err(ZoneError::BudgetExceedsParent)
            {
                return Err(
                    "zero-memory-limit dst3 did not fail fast at begin_descriptor_transfer".into(),
                );
            }
            if race_stale.transfer_result != Err(ZoneError::StalePolicyEpoch)
                || race_mem.transfer_result != Err(ZoneError::BudgetExceedsParent)
                || race_clr.transfer_result != Err(ZoneError::ClearanceExceedsParent)
                || race_clr.sink_after.occupied_handles != 0
                || plane.pending_transfer_count() != 0
            {
                return Err(format!(
                    "secondary race vectors failed: stale={:?} mem={:?} clr={:?}",
                    race_stale.transfer_result, race_mem.transfer_result, race_clr.transfer_result
                ));
            }
            plane
                .release_zone_descriptor(dst2, h_delivered, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .release_zone_descriptor(src, h2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(dst1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(dst2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(dst3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(dst4, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(src, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qiva4\",\"case\":\"{case_id}\",\"limit_won_vectors\":5,\"matched_permitted_delivered\":true,\"exact_reservation_release\":true,\"zero_unauthorized_sink\":true,\"witness_events\":{}}}",
                plane.zones().witness_log().len()
            );
            Ok(())
        }
        "fos-qiva4-race-transfer-commits-before-limit-change-single-decision" => {
            let caps_all = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let mut plane = NativeZonePlane::try_new_root(
                ROOT_REGION,
                1,
                &caps_all,
                root_budget,
                root_clear,
                root_init,
                ZoneLimits::default_root(),
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let zb = Budget {
                cost: 200,
                cpu: 400,
                traffic: Traffic::ZERO,
                memory_guarantee: 4,
                memory_limit: 16,
                priority_ceiling: 3,
                deadline: 8000,
            };
            let src = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5201,
                        template_hash: 0x7201,
                        owner_principal: 20,
                        personality: Personality::Native,
                        role: ZoneRole::Developer,
                        depot_image_digest: 0xD201,
                        capabilities: &caps_all,
                        budget: zb,
                        clearance: root_clear,
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits::default_root(),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let dst = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5202,
                        template_hash: 0x7202,
                        owner_principal: 21,
                        personality: Personality::Native,
                        role: ZoneRole::AgentHarness,
                        depot_image_digest: 0xD202,
                        capabilities: &caps_all,
                        budget: zb,
                        clearance: root_clear,
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 1,
                        max_children: 0,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h = plane
                .create_zone_descriptor(
                    src,
                    10,
                    0x1111,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                    false,
                    0x7777,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let race = plane
                .race_transfer_and_limit_change(
                    &DescriptorTransferRequest {
                        src,
                        dst,
                        src_handle: h,
                        requested_rights: Rights::READ.union(Rights::WRITE),
                        standing_grant: false,
                        transfer_cost: 30,
                        transfer_cpu: 50,
                    },
                    &ZoneLimitUpdate {
                        new_epoch: 2,
                        max_descriptors: Some(0),
                        max_children: None,
                        memory_limit: None,
                        clearance: None,
                        capabilities: None,
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    RaceOrder::TransferCommitsBeforeLimitChange,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let delivered = race
                .transfer_result
                .map_err(|e| format!("transfer should commit first: {e:?}"))?;
            if race.limit_result != Err(ZoneError::ActiveDescriptorsExceedLimit)
                || race.sink_after.occupied_handles != 1
                || race.sink_after.policy_epoch != 1
                || race.sink_after.rights_union_bits != Rights::READ.union(Rights::WRITE).bits()
            {
                return Err(format!("transfer-first race mismatch: {race:?}"));
            }
            // Capability-narrowing below committed READ|WRITE handle MUST ALSO fail cleanly!
            let ro_only = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ,
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            if plane.apply_limit_update(
                dst,
                &ZoneLimitUpdate {
                    new_epoch: 2,
                    max_descriptors: None,
                    max_children: None,
                    memory_limit: None,
                    clearance: None,
                    capabilities: Some(&ro_only),
                    executable_policy: None,
                    autonomy_grades: None,
                    domain_split: None,
                    allow_egress: None,
                },
                &mut alloc,
            ) != Err(ZoneError::ActiveDescriptorsExceedLimit)
            {
                return Err(
                    "narrowing capabilities under live WRITE handle was not refused".into(),
                );
            }
            // Source closes while dst still holds foreign handle -> revokes home object cleanly;
            // dst releases revoked handle -> exact conservation!
            plane
                .close_zone(src, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
            plane
                .release_zone_descriptor(dst, delivered, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Now that active_descriptors == 0, tightening max_descriptors -> 0 SUCCEEDS!
            plane
                .apply_limit_update(
                    dst,
                    &ZoneLimitUpdate {
                        new_epoch: 2,
                        max_descriptors: Some(0),
                        max_children: None,
                        memory_limit: None,
                        clearance: None,
                        capabilities: Some(&ro_only),
                        executable_policy: None,
                        autonomy_grades: None,
                        domain_split: None,
                        allow_egress: None,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(dst, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qiva4\",\"case\":\"{case_id}\",\"transfer_committed_first\":true,\"conflicting_limit_refused\":true,\"post_release_limit_applied\":true,\"foreign_close_conserved\":true,\"witness_events\":{}}}",
                plane.zones().witness_log().len()
            );
            Ok(())
        }
        "fos-qiva4-templates-session-pair-wf3-and-rights-amplification-refusal" => {
            let root_wf3_caps = [
                ZoneCapGrant {
                    object_id: 10,
                    rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    path_hash: 0x5C8A_0001, // private scratch
                    standing_grant: false,
                    network: NetworkCapKind::None,
                },
                ZoneCapGrant {
                    object_id: 20,
                    rights: Rights::READ.union(Rights::TRANSFER),
                    path_hash: 0xBA5E_0001, // shared read-only base
                    standing_grant: true,
                    network: NetworkCapKind::None,
                },
            ];
            let mut plane = NativeZonePlane::try_new_root(
                ROOT_REGION,
                1,
                &root_wf3_caps,
                root_budget,
                root_clear,
                root_init,
                ZoneLimits::default_root(),
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // 1. Tampered / unsigned / zero-version Depot templates MUST fail closed!
            let mut bad_sig = ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1);
            bad_sig.signature_tag ^= 1;
            let mut zero_ver = ZoneTemplate::standard(ZoneTemplateKind::BuildHermetic, 0);
            zero_ver.signature_tag = zero_ver.compute_signature_tag();
            let tpl_budget = Budget {
                cost: 150,
                cpu: 300,
                traffic: Traffic::ZERO,
                memory_guarantee: 4,
                memory_limit: 16,
                priority_ceiling: 3,
                deadline: 8000,
            };
            if plane.create_zone_from_template(
                ZoneId(0),
                &bad_sig,
                0x6001,
                30,
                &root_wf3_caps[..1],
                tpl_budget,
                &mut alloc,
            ) != Err(ZoneError::InvalidTemplate)
                || plane.create_zone_from_template(
                    ZoneId(0),
                    &zero_ver,
                    0x6002,
                    31,
                    &root_wf3_caps[..1],
                    tpl_budget,
                    &mut alloc,
                ) != Err(ZoneError::InvalidTemplate)
            {
                return Err("tampered or zero-version template was not refused".into());
            }
            // NetFacing MUST reject workspace WRITE; ConnectorStrict MUST reject standing_grant!
            let net_tpl = ZoneTemplate::standard(ZoneTemplateKind::NetFacing, 1);
            let conn_tpl = ZoneTemplate::standard(ZoneTemplateKind::ConnectorStrict, 1);
            if plane.create_zone_from_template(
                ZoneId(0),
                &net_tpl,
                0x6003,
                32,
                &root_wf3_caps[..1], // has WRITE -> refused!
                tpl_budget,
                &mut alloc,
            ) != Err(ZoneError::CapabilityExceedsParent)
                || plane.create_zone_from_template(
                    ZoneId(0),
                    &conn_tpl,
                    0x6004,
                    33,
                    &root_wf3_caps[1..], // standing_grant=true -> refused!
                    tpl_budget,
                    &mut alloc,
                ) != Err(ZoneError::SessionSplitViolated)
            {
                return Err("default zone role authority restriction was not enforced".into());
            }

            // 2. Session pair (agent-<session>/harness + agent-<session>/exec) with full 8-domain split!
            let harness_tpl = ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1);
            let exec_tpl = ZoneTemplate::standard(ZoneTemplateKind::AgentExec, 1);
            let exec_caps = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ.union(Rights::WRITE),
                path_hash: 0x5C8A_0001,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            // Standing grant into exec MUST fail atomically without leaving an orphan harness!
            let zones_before_pair = plane.zones().zone_count();
            if plane.create_session_pair(
                ZoneId(0),
                &harness_tpl,
                &exec_tpl,
                0x7001,
                0x7002,
                40,
                41,
                &root_wf3_caps[..1],
                &root_wf3_caps[1..], // standing_grant=true -> refused!
                tpl_budget,
                tpl_budget,
                &mut alloc,
            ) != Err(ZoneError::SessionSplitViolated)
                || plane.zones().zone_count() != zones_before_pair
            {
                return Err("hostile session pair was not atomically refused".into());
            }
            let pair = plane
                .create_session_pair(
                    ZoneId(0),
                    &harness_tpl,
                    &exec_tpl,
                    0x7001,
                    0x7002,
                    40,
                    41,
                    &root_wf3_caps[..1],
                    &exec_caps,
                    tpl_budget,
                    tpl_budget,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // 3. Matched denied vs permitted WF-3 transfers:
            //    - Root holds RO shared base (standing_grant=true) and RW scratch (standing_grant=false).
            //    - Attempt rights amplification (READ|WRITE from READ-only handle) -> RightsAmplification!
            //    - Attempt standing_grant transfer into AgentExec -> SessionSplitViolated!
            //    - Attempt high-clearance secret transfer into low-clearance exec -> ClearanceExceedsParent!
            //    - Attempt limit widening on exec -> LimitWideningForbidden!
            let h_base = plane
                .create_zone_descriptor(
                    ZoneId(0),
                    20,
                    0xBA5E_0001,
                    Rights::READ.union(Rights::TRANSFER),
                    LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001),
                    true,
                    0xBA5E,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h_secret = plane
                .create_zone_descriptor(
                    ZoneId(0),
                    10,
                    0x5C8A_0001,
                    Rights::READ.union(Rights::TRANSFER),
                    LabelSet::new(0x000F, 0x00FF, 0x000F, 0x000F),
                    false,
                    0x5EC7,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h_scratch = plane
                .create_zone_descriptor(
                    pair.harness,
                    10,
                    0x5C8A_0001,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                    false,
                    0x5C8A,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let initial_exec = plane
                .observe_zone_sink(pair.exec)
                .map_err(|e| format!("{e:?}"))?;
            let check_refusal = |plane: &NativeZonePlane, count: usize| -> Result<(), String> {
                let observed = plane
                    .observe_zone_sink(pair.exec)
                    .map_err(|e| format!("{e:?}"))?;
                // No reservation, memory or rights may survive even briefly.
                // Only the refusal evidence is allowed to advance.
                let expected = fos_nucleus_region::zone::ZoneSinkObservation {
                    witness_len: observed.witness_len,
                    witness_head_hash: observed.witness_head_hash,
                    ..initial_exec
                };
                let refusals = plane
                    .zones()
                    .witness_log()
                    .get(initial_exec.witness_len..)
                    .ok_or("zone refusal lost the witness prefix")?;
                if observed != expected
                    || observed.occupied_handles != 0
                    || observed.reserved_descriptors != 0
                    || !observed.counter_matches_table
                    || refusals.len() != count
                    || refusals.iter().any(|event| {
                        event.event_kind != ZoneEventKind::TransferRefused
                            || event.zone_id != pair.exec
                            || event.policy_epoch != initial_exec.policy_epoch
                    })
                {
                    return Err(format!(
                        "WF-3 refusal changed exec or lost evidence: {observed:?}"
                    ));
                }
                Ok(())
            };
            let amp_res = plane.begin_descriptor_transfer(
                &DescriptorTransferRequest {
                    src: ZoneId(0),
                    dst: pair.exec,
                    src_handle: h_base,
                    requested_rights: Rights::READ.union(Rights::WRITE), // source only has READ|TRANSFER!
                    standing_grant: false,
                    transfer_cost: 5,
                    transfer_cpu: 5,
                },
                &mut alloc,
            );
            check_refusal(&plane, 1)?;
            let standing_res = plane.begin_descriptor_transfer(
                &DescriptorTransferRequest {
                    src: ZoneId(0),
                    dst: pair.exec,
                    src_handle: h_base,
                    requested_rights: Rights::READ,
                    standing_grant: true,
                    transfer_cost: 5,
                    transfer_cpu: 5,
                },
                &mut alloc,
            );
            check_refusal(&plane, 2)?;
            let secret_res = plane.begin_descriptor_transfer(
                &DescriptorTransferRequest {
                    src: ZoneId(0),
                    dst: pair.exec,
                    src_handle: h_secret,
                    requested_rights: Rights::READ,
                    standing_grant: false,
                    transfer_cost: 5,
                    transfer_cpu: 5,
                },
                &mut alloc,
            );
            check_refusal(&plane, 3)?;
            let widen_res = plane.apply_limit_update(
                pair.exec,
                &ZoneLimitUpdate {
                    new_epoch: 2,
                    max_descriptors: Some(16), // > 8 -> MUST fail!
                    max_children: None,
                    memory_limit: None,
                    clearance: None,
                    capabilities: None,
                    executable_policy: None,
                    autonomy_grades: None,
                    domain_split: None,
                    allow_egress: None,
                },
                &mut alloc,
            );
            check_refusal(&plane, 3)?;
            let (
                Err(ZoneError::RightsAmplification),
                Err(ZoneError::SessionSplitViolated),
                Err(ZoneError::ClearanceExceedsParent),
                Err(ZoneError::LimitWideningForbidden),
            ) = (&amp_res, &standing_res, &secret_res, &widen_res)
            else {
                return Err(format!(
                    "WF-3 hostile controls mismatch: amp={amp_res:?} standing={standing_res:?} secret={secret_res:?} widen={widen_res:?}"
                ));
            };

            // Permitted control: attenuated scratch transfer from harness -> exec SUCCEEDS!
            let rid = plane
                .begin_descriptor_transfer(
                    &DescriptorTransferRequest {
                        src: pair.harness,
                        dst: pair.exec,
                        src_handle: h_scratch,
                        requested_rights: Rights::READ.union(Rights::WRITE),
                        standing_grant: false,
                        transfer_cost: 10,
                        transfer_cpu: 10,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h_exec_scratch = plane
                .commit_descriptor_transfer(rid, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let exec_sink_permitted = plane
                .observe_zone_sink(pair.exec)
                .map_err(|e| format!("{e:?}"))?;
            if exec_sink_permitted.occupied_handles != 1
                || exec_sink_permitted.any_handle_exceeds_policy
                || exec_sink_permitted.rights_union_bits != Rights::READ.union(Rights::WRITE).bits()
            {
                return Err(format!(
                    "WF-3 permitted scratch sink mismatch: {exec_sink_permitted:?}"
                ));
            }

            plane
                .release_zone_descriptor(pair.exec, h_exec_scratch, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .release_zone_descriptor(ZoneId(0), h_base, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .release_zone_descriptor(ZoneId(0), h_secret, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(pair.exec, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane
                .close_zone(pair.harness, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qiva4\",\"case\":\"{case_id}\",\"invalid_templates_refused\":true,\"session_pair_isolated\":true,\"rights_amplification_refused\":true,\"permitted_scratch_delivered\":true,\"witness_events\":{}}}",
                plane.zones().witness_log().len()
            );
            Ok(())
        }
        "fos-qiva4-oom-rollback-and-seeded-negative-controls" => {
            let caps_all = [ZoneCapGrant {
                object_id: 10,
                rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                path_hash: 0x1111,
                standing_grant: false,
                network: NetworkCapKind::None,
            }];
            let mut plane = NativeZonePlane::try_new_root(
                ROOT_REGION,
                1,
                &caps_all,
                root_budget,
                root_clear,
                root_init,
                ZoneLimits::default_root(),
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let zb = Budget {
                cost: 150,
                cpu: 300,
                traffic: Traffic::ZERO,
                memory_guarantee: 4,
                memory_limit: 16,
                priority_ceiling: 3,
                deadline: 8000,
            };
            let src = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5401,
                        template_hash: 0x7401,
                        owner_principal: 50,
                        personality: Personality::Native,
                        role: ZoneRole::Developer,
                        depot_image_digest: 0xD401,
                        capabilities: &caps_all,
                        budget: zb,
                        clearance: root_clear,
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits::default_root(),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let dst = plane
                .create_child_zone(
                    ZoneId(0),
                    &ChildZoneSpec {
                        name_hash: 0x5402,
                        template_hash: 0x7402,
                        owner_principal: 51,
                        personality: Personality::Native,
                        role: ZoneRole::AgentHarness,
                        depot_image_digest: 0xD402,
                        capabilities: &caps_all,
                        budget: zb,
                        clearance: root_clear,
                        initial_label: root_init,
                        allow_zone_create: false,
                        allow_egress: true,
                        mediation_level: 1,
                    },
                    ZoneLimits {
                        max_descriptors: 4,
                        max_children: 0,
                        executable_policy: ExecutablePolicy::SealedOnly,
                        autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                        domain_split: DomainIsolationMask::ALL,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h = plane
                .create_zone_descriptor(
                    src,
                    10,
                    0x1111,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    root_init,
                    false,
                    0x1234,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // 1. OOM sweep on begin + commit transfer: EVERY OOM leaves zero leaked reservations/handles!
            let mut begin_oom_hits = 0u32;
            let mut commit_oom_hits = 0u32;
            for nth in 1..=8usize {
                let mut oom_alloc = AllocBudget::fail_on(nth);
                let res_b = plane.begin_descriptor_transfer(
                    &DescriptorTransferRequest {
                        src,
                        dst,
                        src_handle: h,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 10,
                        transfer_cpu: 10,
                    },
                    &mut oom_alloc,
                );
                match res_b {
                    Err(ZoneError::OutOfMemory) => {
                        begin_oom_hits += 1;
                        plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
                        if plane.pending_transfer_count() != 0 {
                            return Err("begin OOM leaked a pending transfer".into());
                        }
                    }
                    Ok(rid) => {
                        let res_c = plane.commit_descriptor_transfer(rid, &mut oom_alloc);
                        match res_c {
                            Err(ZoneError::OutOfMemory) => {
                                commit_oom_hits += 1;
                                plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
                                if plane
                                    .transfer_record(rid)
                                    .map_err(|e| format!("{e:?}"))?
                                    .state
                                    != ReservationState::Aborted
                                    || plane.pending_transfer_count() != 0
                                    || plane
                                        .observe_zone_sink(dst)
                                        .map_err(|e| format!("{e:?}"))?
                                        .occupied_handles
                                        != 0
                                {
                                    return Err(
                                        "commit OOM leaked reservation or destination handle"
                                            .into(),
                                    );
                                }
                            }
                            Ok(delivered) => {
                                plane.verify_invariants().map_err(|e| format!("{e:?}"))?;
                                // Delivered on final unrestricted step; run seeded negative controls now!
                                // Negative control A: leaked reserved_descriptors counter!
                                plane
                                    .corrupt_reserved_descriptors_for_test(dst, 1)
                                    .map_err(|e| format!("{e:?}"))?;
                                let leak_caught = plane.verify_invariants()
                                    == Err(ZoneError::InvariantViolation(
                                        "leaked or mismatched reserved_descriptors",
                                    ));
                                // Negative control B: policy drop leaving live handle above policy!
                                plane
                                    .corrupt_zone_policy_for_test(dst)
                                    .map_err(|e| format!("{e:?}"))?;
                                let sink_after_corrupt =
                                    plane.observe_zone_sink(dst).map_err(|e| format!("{e:?}"))?;
                                let policy_caught = sink_after_corrupt.any_handle_exceeds_policy
                                    && plane.verify_invariants()
                                        == Err(ZoneError::InvariantViolation(
                                            "native handle exceeds zone capability policy or clearance",
                                        ));
                                let _ = delivered;
                                if !leak_caught
                                    || !policy_caught
                                    || begin_oom_hits == 0
                                    || commit_oom_hits == 0
                                {
                                    return Err(format!(
                                        "negative controls or OOM sweep vacuous: begin_oom={begin_oom_hits} commit_oom={commit_oom_hits} leak={leak_caught} policy={policy_caught}"
                                    ));
                                }
                                println!(
                                    "{{\"status\":\"passed\",\"unit\":\"fos-qiva4\",\"case\":\"{case_id}\",\"begin_oom_hits\":{begin_oom_hits},\"commit_oom_hits\":{commit_oom_hits},\"reservation_leak_caught\":true,\"policy_breach_caught\":true}}"
                                );
                                return Ok(());
                            }
                            Err(other) => {
                                return Err(format!("unexpected commit OOM error: {other:?}"));
                            }
                        }
                    }
                    Err(other) => return Err(format!("unexpected begin OOM error: {other:?}")),
                }
            }
            Err("OOM sweep never reached clean commit".into())
        }
        other => Err(format!("unknown sec02 case `{other}`")),
    }
}

fn cmd_sto02(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let init_elf = vec![0x7Fu8; BOOTFS_PAGE_SIZE + 123]; // 2 pages!
    let manifest_bytes = b"service init@1; slot=0; sealed=true;";
    let blockd_bin = vec![0x5Au8; BOOTFS_PAGE_SIZE * 2]; // exact 2 pages!

    let order_a = [
        BootfsInput {
            path: "/sbin/init",
            mode: MODE_READ | MODE_EXEC,
            body: &init_elf,
        },
        BootfsInput {
            path: "/etc/boot.manifest",
            mode: MODE_READ,
            body: manifest_bytes,
        },
        BootfsInput {
            path: "/sbin/blockd",
            mode: MODE_READ | MODE_EXEC,
            body: &blockd_bin,
        },
    ];
    // Shuffled input order!
    let order_b = [order_a[2], order_a[0], order_a[1]];

    match case_id {
        "fos-ayma-shuffled-inputs-yield-identical-bootfs-and-root-digest" => {
            let built_a = build_bootfs(&order_a, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let built_b = build_bootfs(&order_b, &mut alloc).map_err(|e| format!("{e:?}"))?;
            if built_a.image.as_slice() != built_b.image.as_slice()
                || built_a.root_digest != built_b.root_digest
            {
                return Err("shuffled bootfs inputs diverged!".into());
            }
            // Reject writable mode bit (`FOS-INV-11`)!
            let bad_wx = [BootfsInput {
                path: "/sbin/evil",
                mode: MODE_READ | MODE_WRITE,
                body: b"nope",
            }];
            if build_bootfs(&bad_wx, &mut alloc).err() != Some(BootfsError::WritableModeForbidden) {
                return Err("writable mode bit was not refused".into());
            }
            let mut archive = BootfsArchive::mount(
                built_a.image.as_slice(),
                Some(built_a.root_digest),
                &mut alloc,
            )
            .map_err(|(e, _)| format!("{e:?}"))?;
            archive.verify_wx_audit().map_err(|e| format!("{e:?}"))?;
            let init_obj = archive
                .open_sealed("/sbin/init", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if !init_obj.is_wx_clean()
                || init_obj.try_write() != Err(BootfsError::SealedObjectImmutable)
                || init_obj.try_truncate() != Err(BootfsError::SealedObjectImmutable)
                || !init_obj.body_offset.is_multiple_of(BOOTFS_PAGE_SIZE as u64)
            {
                return Err("sealed bootfs object violated W^X or alignment".into());
            }
            // Fault both pages of /sbin/init cleanly!
            let p0 = archive
                .fault_page_from_image(&init_obj, 0, built_a.image.as_slice(), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p1 = archive
                .fault_page_from_image(&init_obj, 1, built_a.image.as_slice(), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if p0[0] != 0x7F || p1[122] != 0x7F || p1[123] != 0x00 {
                return Err("bootfs page contents or zero-padding mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ayma\",\"case\":\"{case_id}\",\"deterministic_identical\":true,\"wx_clean\":true,\"entries\":{}}}",
                archive.entry_count()
            );
            Ok(())
        }
        "fos-omq9-reject-malformed-offset-and-evicted-page-reread-tamper" => {
            let built = build_bootfs(&order_a, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let mut archive =
                BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc)
                    .map_err(|(e, _)| format!("{e:?}"))?;

            // 1. Flip a table body_offset BEYOND the archive length -> MUST refuse BEFORE exposing bytes
            //    with typed MalformedOffset + failure evidence!
            let mut bad_offset_img = built.image.as_slice().to_vec();
            let oob_off = (bad_offset_img.len() as u64) + 8192;
            // Entry 0 starts at byte 64; body_offset is at +12 = byte 76..84!
            bad_offset_img[76..84].copy_from_slice(&oob_off.to_le_bytes());
            match BootfsArchive::mount(&bad_offset_img, None, &mut alloc) {
                Err((BootfsError::MalformedOffset, ev))
                    if ev.error == BootfsError::MalformedOffset => {}
                other => return Err(format!("OOB table offset not refused cleanly: {other:?}")),
            }

            // 2. Flip 1 byte in metadata table/hash area -> RootDigestMismatch + evidence!
            let mut tampered_meta = built.image.as_slice().to_vec();
            tampered_meta[100] ^= 0x01;
            match BootfsArchive::mount(&tampered_meta, Some(built.root_digest), &mut alloc) {
                Err((_, ev))
                    if ev.error == BootfsError::RootDigestMismatch
                        || ev.error == BootfsError::MalformedOffset
                        || ev.error == BootfsError::InvalidPath
                        || ev.error == BootfsError::WritableModeForbidden => {}
                other => return Err(format!("1-byte metadata flip not refused: {other:?}")),
            }

            // 3. Evicted page reread from block device with 1 flipped byte -> PageHashMismatch BEFORE
            //    exposing bytes + failure evidence preserved!
            let obj = archive
                .open_sealed("/sbin/blockd", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut reread_page = archive
                .fault_page_from_image(&obj, 1, built.image.as_slice(), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            reread_page[2048] ^= 0x80;
            if archive.verify_and_fault_page(&obj, 1, &reread_page, &mut alloc)
                != Err(BootfsError::PageHashMismatch)
            {
                return Err("tampered evicted page reread was not refused!".into());
            }
            if archive.evidence().len() != 1
                || archive.evidence()[0].error != BootfsError::PageHashMismatch
                || archive.evidence()[0].page_index != 1
            {
                return Err("missing failure evidence on evicted-page tamper".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-omq9\",\"case\":\"{case_id}\",\"malformed_offset_refused\":true,\"meta_tamper_refused\":true,\"evicted_reread_tamper_refused\":true,\"evidence_records\":{}}}",
                archive.evidence().len()
            );
            Ok(())
        }
        "fos-gmu0o-19-sto02-oom-evidence-gap-and-hash-refusal" => {
            let built = build_bootfs(&order_a, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let mut archive =
                BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc)
                    .map_err(|(e, _)| format!("{e:?}"))?;
            let obj = archive
                .open_sealed("/sbin/blockd", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut bad_page = archive
                .fault_page_from_image(&obj, 1, built.image.as_slice(), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            bad_page[64] ^= 0x55;

            // Exhaust allocation budget at the evidence push: mismatch MUST STILL refuse,
            // raise the lost-evidence counter, and advance next_evidence_seq!
            let mut oom = AllocBudget::fail_on(1);
            if archive.verify_and_fault_page(&obj, 1, &bad_page, &mut oom)
                != Err(BootfsError::PageHashMismatch)
            {
                return Err("tampered page was not refused under exhausted budget".into());
            }
            if !archive.evidence().is_empty()
                || archive.lost_evidence_counts().page_hash_mismatch != 1
                || archive.next_evidence_seq() != 2
            {
                return Err(format!(
                    "expected lost page_hash_mismatch=1 and next_seq=2, got lost={:?} next={}",
                    archive.lost_evidence_counts(),
                    archive.next_evidence_seq()
                ));
            }
            // Restore memory and trigger a second mismatch -> recorded entry MUST show seq==2 gap!
            if archive.verify_and_fault_page(&obj, 1, &bad_page, &mut alloc)
                != Err(BootfsError::PageHashMismatch)
            {
                return Err("second tampered page was not refused".into());
            }
            if archive.evidence().len() != 1 || archive.evidence()[0].seq != 2 {
                return Err(format!(
                    "expected seq==2 gap after 1 dropped evidence record, got {:?}",
                    archive.evidence()
                ));
            }
            archive.verify_wx_audit().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.19\",\"case\":\"{case_id}\",\"oom_refused\":true,\"lost_page_hash\":{},\"recovered_seq\":{},\"next_seq\":{}}}",
                archive.lost_evidence_counts().page_hash_mismatch,
                archive.evidence()[0].seq,
                archive.next_evidence_seq()
            );
            Ok(())
        }
        other => Err(format!("unknown sto02 case `{other}`")),
    }
}

fn cmd_nuc19(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let msix = MsixWindow {
        table_pa: 0xFEB0_2000, // inside [0xFEB0_0000, 0xFEB0_4000) under 16 KiB granule!
        table_len: SCENARIO_MSIX_REG_LEN,
        pba_pa: 0xFEB0_3000,
        pba_len: SCENARIO_MSIX_REG_LEN,
    };
    let mk_guard = |cls: VirtioDeviceClass,
                    alloc: &mut AllocBudget|
     -> Result<VirtqueueGuard, String> {
        let mut g = VirtqueueGuard::negotiate(cls, false, VIRTIO_F_VERSION_1, true, false, msix, 4)
            .map_err(|e| format!("{e:?}"))?;
        let rw = Rights::READ.union(Rights::WRITE);
        g.register_buffer(1, 0x100, SCENARIO_DMA_BYTES, rw, false, false, alloc)
            .map_err(|e| format!("{e:?}"))?;
        g.register_buffer(2, 0x101, SCENARIO_DMA_BYTES, rw, false, false, alloc)
            .map_err(|e| format!("{e:?}"))?;
        g.register_buffer(3, 0x102, SCENARIO_DMA_BYTES, rw, false, false, alloc)
            .map_err(|e| format!("{e:?}"))?;
        g.create_guarded_queue(0, 16, 1, 2, 3, alloc)
            .map_err(|e| format!("{e:?}"))?;
        Ok(g)
    };

    match case_id {
        "fos-7r5m-reject-packed-queues-and-16k-msix-alias" => {
            // Packed & indirect queues, legacy BAR0, and uncovered device classes MUST be refused!
            if VirtqueueGuard::negotiate(
                VirtioDeviceClass::Block,
                false,
                VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED,
                true,
                false,
                msix,
                1,
            )
            .err()
                != Some(GuardError::IndirectOrPackedDenied)
                || VirtqueueGuard::negotiate(
                    VirtioDeviceClass::Block,
                    false,
                    VIRTIO_F_VERSION_1 | VIRTIO_F_RING_INDIRECT_DESC,
                    true,
                    false,
                    msix,
                    1,
                )
                .err()
                    != Some(GuardError::IndirectOrPackedDenied)
                || VirtqueueGuard::negotiate(
                    VirtioDeviceClass::Block,
                    true,
                    VIRTIO_F_VERSION_1,
                    true,
                    false,
                    msix,
                    1,
                )
                .err()
                    != Some(GuardError::LegacyBar0Denied)
                || VirtqueueGuard::negotiate(
                    VirtioDeviceClass::UncoveredVendor,
                    false,
                    VIRTIO_F_VERSION_1,
                    true,
                    false,
                    msix,
                    1,
                )
                .err()
                    != Some(GuardError::DeviceClassUncovered)
            {
                return Err("negotiation lockdown missed packed/indirect/legacy/uncovered".into());
            }

            // Qualified IOMMU translation requires BOTH ACCESS_PLATFORM and backend enforcement!
            let iommu = VirtqueueGuard::negotiate(
                VirtioDeviceClass::Block,
                false,
                VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM,
                true,
                true,
                msix,
                1,
            )
            .map_err(|e| format!("{e:?}"))?;
            if iommu.mode() != TransportMode::TranslatedIommu {
                return Err("expected TranslatedIommu mode".into());
            }

            // 16 KiB alias check: window at 0xFEB0_0000 (len 0x1000) is disjoint at 4 KiB,
            // BUT overlaps MSI-X table (0xFEB0_2000) under 16 KiB granule -> MUST BE REJECTED!
            let mut g = mk_guard(VirtioDeviceClass::Block, &mut alloc)?;
            g.check_register_window(0xFEB0_0000, SCENARIO_MSIX_REG_LEN, PAGE_SIZE_4K, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if g.check_register_window(
                0xFEB0_0000,
                SCENARIO_MSIX_REG_LEN,
                PAGE_SIZE_16K,
                &mut alloc,
            ) != Err(GuardError::MsixAliasOrWriteDenied)
                || g.driver_write_msix_table(0xFEB0_2000, &mut alloc)
                    != Err(GuardError::MsixAliasOrWriteDenied)
            {
                return Err("16 KiB MSI-X alias or direct MSI-X write was not rejected".into());
            }
            g.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7r5m\",\"case\":\"{case_id}\",\"packed_rejected\":true,\"msix_16k_alias_rejected\":true,\"refusals\":{}}}",
                g.refusals().len()
            );
            Ok(())
        }
        "fos-05yk-invalid-mq-commands-refused" => {
            use DmaDirection::{DeviceRead as R, DeviceWrite as W};
            let err = |e: GuardError| format!("{e:?}");
            let net = |features: u64, pairs: u16| {
                VirtqueueGuard::negotiate(
                    VirtioDeviceClass::Net,
                    false,
                    VIRTIO_F_VERSION_1 | features,
                    true,
                    false,
                    msix,
                    pairs,
                )
            };
            let both = VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
            // Half of the pair, or a pair count the device cannot have, is
            // refused at negotiation.
            if net(VIRTIO_NET_F_CTRL_VQ, 4).err() != Some(GuardError::MqWithoutControlQueue)
                || net(VIRTIO_NET_F_MQ, 4).err() != Some(GuardError::MqWithoutControlQueue)
                || net(both, 0).err() != Some(GuardError::InvalidConfig)
            {
                return Err("half of CTRL_VQ+MQ or zero pairs negotiated".into());
            }
            let mut g = net(both, 4).map_err(err)?;
            let rw = Rights::READ.union(Rights::WRITE);
            for (n, queue) in [0u16, 2, 8].into_iter().enumerate() {
                let h = 10 + 3 * n as u64;
                for i in h..h + 3 {
                    g.register_buffer(
                        i,
                        0x300 + i,
                        SCENARIO_DMA_BYTES,
                        rw,
                        false,
                        false,
                        &mut alloc,
                    )
                    .map_err(err)?;
                }
                g.create_guarded_queue(queue, 16, h, h + 1, h + 2, &mut alloc)
                    .map_err(err)?;
            }
            g.register_buffer(99, 0x400, SCENARIO_DMA_BYTES, rw, false, false, &mut alloc)
                .map_err(err)?;
            let mut at = 0u64;
            let mut chain = |parts: &[(u64, DmaDirection)]| -> Vec<GuardDescRequest> {
                parts
                    .iter()
                    .map(|&(len, direction)| {
                        at += 64;
                        GuardDescRequest {
                            buf_handle: 99,
                            offset: at,
                            len,
                            direction,
                        }
                    })
                    .collect()
            };
            let command = [(2, R), (2, R), (1, W)];
            let invalid = Some(GuardError::InvalidMqCommand);
            // Nothing authorized: the control queue admits nothing and only
            // the first pair runs.
            if g.poll_submit_chain(8, &chain(&command), &mut alloc).err() != invalid
                || g.poll_submit_chain(2, &chain(&[(64, W)]), &mut alloc).err()
                    != Some(GuardError::QueuePairInactive)
            {
                return Err("unauthorized control chain or inactive pair admitted".into());
            }
            // Hostile framing: short, long, wrong class or command, no pairs,
            // more pairs than the device has.
            let hostile: [&[u8]; 7] = [
                &[],
                &[4, 0, 3],
                &[4, 0, 3, 0, 0],
                &[5, 0, 3, 0],
                &[4, 1, 3, 0],
                &[4, 0, 0, 0],
                &[4, 0, 5, 0],
            ];
            if let Some(bad) = hostile
                .into_iter()
                .find(|bad| g.authorize_net_control(bad, &mut alloc).err() != invalid)
            {
                return Err(format!("hostile MQ command {bad:?} authorized"));
            }
            // One exact command at a time, published once in its own shape,
            // and answered only in its own epoch.
            if g.authorize_net_control(&[4, 0, 2, 0], &mut alloc) != Ok(2)
                || g.authorize_net_control(&[4, 0, 3, 0], &mut alloc).err() != invalid
            {
                return Err("a second MQ command authorized while one is pending".into());
            }
            let epoch = g.reset_epoch();
            if g.reconcile_net_control(epoch, 1, 0, &mut alloc).err() != invalid {
                return Err("a reply accepted before publication".into());
            }
            let shapes: [&[(u64, DmaDirection)]; 4] = [
                &[(2, R), (1, W)],
                &[(4, R), (2, W)],
                &[(6, R), (1, W)],
                &[(4, R)],
            ];
            if let Some(shape) = shapes
                .into_iter()
                .find(|shape| g.poll_submit_chain(8, &chain(shape), &mut alloc).err() != invalid)
            {
                return Err(format!("control chain {shape:?} admitted"));
            }
            if g.poll_submit_chain(8, &chain(&command), &mut alloc)
                .is_err()
                || g.poll_submit_chain(8, &chain(&command), &mut alloc).err() != invalid
            {
                return Err("the command was not published exactly once".into());
            }
            if g.reconcile_net_control(epoch + 1, 1, 0, &mut alloc).err() != invalid
                || g.active_mq_pairs() != 1
            {
                return Err("a forged-epoch reply changed the pair count".into());
            }
            if g.reconcile_net_control(epoch, 1, 0, &mut alloc) != Ok(2)
                || g.reconcile_net_control(epoch, 1, 0, &mut alloc).err() != invalid
                || g.poll_submit_chain(2, &chain(&[(64, W)]), &mut alloc)
                    .is_err()
            {
                return Err("an acknowledged command did not open exactly pair 1".into());
            }
            // A reset runs one pair again.
            let next = g.begin_device_reset(false);
            g.complete_verified_reset(next, true, &mut alloc)
                .map_err(err)?;
            if g.active_mq_pairs() != 1
                || g.poll_submit_chain(2, &chain(&[(64, W)]), &mut alloc).err()
                    != Some(GuardError::QueuePairInactive)
            {
                return Err("reset kept the second pair".into());
            }
            g.verify_invariants().map_err(err)?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-05yk\",\"case\":\"{case_id}\",\"half_pair_refused\":true,\"hostile_commands_refused\":{},\"bad_shapes_refused\":{},\"forged_epoch_refused\":true,\"pairs_after_ack\":2,\"pairs_after_reset\":1,\"refusals\":{}}}",
                hostile.len(),
                shapes.len(),
                g.refusals().len()
            );
            Ok(())
        }
        "fos-tjzk-refuse-oob-extent-before-advancing-queue-index" => {
            let mut g = mk_guard(VirtioDeviceClass::Block, &mut alloc)?;
            let rw = Rights::READ.union(Rights::WRITE);
            g.register_buffer(10, 0x200, SCENARIO_DMA_BYTES, rw, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let before_avail = g.queue(0).ok_or("q0")?.avail_idx;
            // Range crossing validated extent (offset 3072 + len 2048 > 4096) -> REFUSED BEFORE avail_idx advances!
            let oob = [GuardDescRequest {
                buf_handle: 10,
                offset: 3072,
                len: 2048,
                direction: DmaDirection::DeviceWrite,
            }];
            if g.poll_submit_chain(0, &oob, &mut alloc) != Err(GuardError::ExtentOutOfBounds)
                || g.queue(0).ok_or("q0")?.avail_idx != before_avail
            {
                return Err("OOB extent advanced avail_idx or was not refused".into());
            }
            // Also releasing a ring buffer pinned by the queue MUST fail!
            if g.release_buffer(1, &mut alloc) != Err(GuardError::BufferPinnedByLiveDescriptor) {
                return Err("ring buffer handle released while pinned by queue".into());
            }
            g.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-tjzk\",\"case\":\"{case_id}\",\"oob_refused\":true,\"avail_idx_unchanged\":true}}"
            );
            Ok(())
        }
        "fos-3kd9-duplicate-interior-and-reversed-dma-direction-rejected" => {
            let mut g = mk_guard(VirtioDeviceClass::Net, &mut alloc)?;
            let rw = Rights::READ.union(Rights::WRITE);
            g.register_buffer(20, 0x300, 8192, rw, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.register_buffer(
                21,
                0x310,
                SCENARIO_DMA_BYTES,
                Rights::READ,
                true,
                false,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Publish valid live range [0, 4096) on handle 20!
            let (didx, dgen) = g
                .poll_submit_chain(
                    0,
                    &[GuardDescRequest {
                        buf_handle: 20,
                        offset: 0,
                        len: SCENARIO_DMA_BYTES,
                        direction: DmaDirection::DeviceWrite,
                    }],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // 1. Duplicate / interior overlap [1024, 2048) MUST fail while retaining live pin!
            if g.poll_submit_chain(
                0,
                &[GuardDescRequest {
                    buf_handle: 20,
                    offset: 1024,
                    len: 1024,
                    direction: DmaDirection::DeviceRead,
                }],
                &mut alloc,
            ) != Err(GuardError::DuplicateOrInteriorPublication)
            {
                return Err("duplicate interior publication was not refused".into());
            }

            // 2. Reversed DMA direction (DeviceWrite into sealed read-only handle 21) MUST fail!
            if g.poll_submit_chain(
                0,
                &[GuardDescRequest {
                    buf_handle: 21,
                    offset: 0,
                    len: 512,
                    direction: DmaDirection::DeviceWrite,
                }],
                &mut alloc,
            ) != Err(GuardError::ReversedDmaDirection)
            {
                return Err("reversed DMA direction into read-only handle was not refused".into());
            }

            // 3. Releasing handle 20 under live descriptor MUST fail; invalid MQ command MUST fail;
            //    after completion, reusing retired descriptor index MUST fail!
            if g.release_buffer(20, &mut alloc) != Err(GuardError::BufferPinnedByLiveDescriptor)
                || g.validate_net_mq_command(99, &mut alloc) != Err(GuardError::InvalidMqCommand)
            {
                return Err("pinned release or invalid MQ command not refused".into());
            }
            g.complete_descriptor(0, didx, dgen, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if g.complete_descriptor(0, didx, dgen, &mut alloc)
                != Err(GuardError::StaleDescriptorIndex)
            {
                return Err("reused retired descriptor index was not refused".into());
            }
            g.release_buffer(20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-3kd9\",\"case\":\"{case_id}\",\"interior_dup_refused\":true,\"reversed_dma_refused\":true,\"live_pin_retained\":true,\"retired_reuse_refused\":true}}"
            );
            Ok(())
        }
        "fos-sv7a-polled-submission-refuses-direct-queue-addr-write" => {
            let mut g = mk_guard(VirtioDeviceClass::Block, &mut alloc)?;
            let rw = Rights::READ.union(Rights::WRITE);
            g.register_buffer(30, 0x400, SCENARIO_DMA_BYTES, rw, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let before_q = g.queue(0).ok_or("q0")?;

            // Polled submission succeeds without granting BAR access!
            let (idx, dgen) = g
                .poll_submit_chain(
                    0,
                    &[GuardDescRequest {
                        buf_handle: 30,
                        offset: 0,
                        len: 512,
                        direction: DmaDirection::DeviceRead,
                    }],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            // Direct queue-address programming MUST fail & preserve guarded queue PFNs!
            if g.driver_write_queue_addr_reg(0, 0xDEAD_BEEF_0000, &mut alloc)
                != Err(GuardError::QueueAddrWriteDenied)
            {
                return Err("direct queue address write was not refused".into());
            }
            let after_q = g.queue(0).ok_or("q0")?;
            if after_q.desc_pfn != before_q.desc_pfn
                || after_q.avail_pfn != before_q.avail_pfn
                || after_q.used_pfn != before_q.used_pfn
                || after_q.polled_batches != 1
            {
                return Err("guarded queue configuration changed after refused BAR write".into());
            }
            g.complete_descriptor(0, idx, dgen, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-sv7a\",\"case\":\"{case_id}\",\"polled_batches\":1,\"bar_write_refused\":true,\"queue_cfg_preserved\":true}}"
            );
            Ok(())
        }
        "fos-59b1-gpu-cross-queue-reuse-and-stale-reset-reply-rejected" => {
            let mut g = mk_guard(VirtioDeviceClass::Gpu2d, &mut alloc)?;
            let rw = Rights::READ.union(Rights::WRITE);
            // 32 MiB backing buffer (8,192 discontiguous 4 KiB pages!) + read-only sealed target!
            g.register_buffer(40, 0x500, 32 * 1024 * 1024, rw, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.register_buffer(
                41,
                0x600,
                SCENARIO_DMA_BYTES,
                Rights::READ,
                true,
                false,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Attach 8,192-page discontiguous backing to resource 1 on queue 0!
            let sg_count = g
                .gpu_attach_backing(
                    1,
                    0,
                    40,
                    0,
                    32 * 1024 * 1024,
                    MAX_GPU_SG_PAGES,
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if sg_count != MAX_GPU_SG_PAGES {
                return Err("expected 8192 SG pages".into());
            }

            // 1. Cross-queue reuse of handle 40 on queue 1 BEFORE detach MUST fail!
            // 2. Duplicate live resource ID 1 MUST fail!
            // 3. Out-of-buffer GPU command & host readback into sealed read-only handle 41 MUST fail!
            if g.gpu_attach_backing(2, 1, 40, 0, SCENARIO_DMA_BYTES, 1, false, &mut alloc)
                != Err(GuardError::GpuBackingInUseAcrossQueues)
                || g.gpu_attach_backing(1, 0, 41, 0, SCENARIO_DMA_BYTES, 1, false, &mut alloc)
                    != Err(GuardError::DuplicateGpuResourceId)
                || g.gpu_attach_backing(3, 0, 41, 2048, SCENARIO_DMA_BYTES, 1, false, &mut alloc)
                    != Err(GuardError::GpuCommandOutOfBounds)
                || g.gpu_attach_backing(4, 0, 41, 0, SCENARIO_DMA_BYTES, 1, true, &mut alloc)
                    != Err(GuardError::GpuReadbackTargetNotWritable)
            {
                return Err("GPU backing security check failed".into());
            }

            // 4. Begin reset requiring ATC drain -> stale/forged reset reply (old epoch 1) & un-drained ATC
            //    MUST both refuse while retaining buffer pins!
            let new_epoch = g.begin_device_reset(true);
            if g.complete_verified_reset(new_epoch - 1, true, &mut alloc)
                != Err(GuardError::StaleOrForgedResetReply)
                || g.complete_verified_reset(new_epoch, false, &mut alloc)
                    != Err(GuardError::DelayedAtcPending)
                || g.release_buffer(40, &mut alloc) != Err(GuardError::DelayedAtcPending)
            {
                return Err("stale reset reply or delayed ATC did not retain pins".into());
            }

            // 5. Verified reset with matching epoch + ATC drained retires pins cleanly -> buffer releasable!
            g.complete_verified_reset(new_epoch, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.release_buffer(40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            g.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-59b1\",\"case\":\"{case_id}\",\"sg_pages\":{MAX_GPU_SG_PAGES},\"cross_queue_refused\":true,\"stale_reset_refused\":true,\"atc_retained_pins\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc19 case `{other}`")),
    }
}

fn cmd_nuc16(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-gr32-interrupt-partial-hold-reclaim-once-preserve-sibling" => {
            let mut rt = ContainmentRuntime::new(256);
            let inst_a = rt
                .create_instance(1, 1, 0x1000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inst_b = rt
                .create_instance(2, 2, 0x2000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Sharing a protection key across concurrently reachable arenas MUST be refused!
            if rt.create_instance(3, 1, 0x3000_0000, 16, 1000, &mut alloc)
                != Err(ContainmentError::DuplicateProtectionKey)
            {
                return Err("duplicate protection key across active arenas was not refused".into());
            }
            rt.register_thread(10, inst_a, 0xC000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Committed hold + interrupted partial hold (ledger publication cut mid-flight) on inst_a,
            // plus sibling allocation on inst_b!
            rt.acquire_hold(inst_a, 100, 4, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.acquire_hold(inst_a, 101, 6, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.acquire_hold(inst_b, 200, 8, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let frames_with_only_b = 256 - 16 - 8;

            // Fault inst_a -> BOTH committed and partial holds reclaimed EXACTLY ONCE; inst_b intact!
            rt.inject_component_fault(inst_a, 10, ComponentFaultKind::Panic, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rt.current_free_frames() != frames_with_only_b
                || rt.instance(inst_b).map_err(|e| format!("{e:?}"))?.state != InstanceState::Active
                || rt
                    .instance(inst_b)
                    .map_err(|e| format!("{e:?}"))?
                    .heap_bytes_allocated
                    != 8 * rt.page_size()
            {
                return Err("partial hold reclaim leaked frames or damaged sibling arena".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gr32\",\"case\":\"{case_id}\",\"free_frames\":{frames_with_only_b},\"sibling_intact\":true}}"
            );
            Ok(())
        }
        "fos-b94g-fault-sleeping-lock-owner-wake-waiters-clear-pi" => {
            let mut rt = ContainmentRuntime::new(256);
            let inst = rt
                .create_instance(1, 1, 0x1000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(1, inst, 0xC001, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(2, inst, 0xC002, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(3, inst, 0xC003, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.create_lock(77, inst, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Thread 1 acquires sleeping lock 77; threads 2 and 3 queue with priority inheritance!
            if !rt
                .lock_acquire_or_wait(77, 1, 5)
                .map_err(|e| format!("{e:?}"))?
                || rt
                    .lock_acquire_or_wait(77, 2, 2)
                    .map_err(|e| format!("{e:?}"))?
                || rt
                    .lock_acquire_or_wait(77, 3, 1)
                    .map_err(|e| format!("{e:?}"))?
            {
                return Err("lock acquisition/wait queue setup failed".into());
            }
            if rt
                .lock(77)
                .map_err(|e| format!("{e:?}"))?
                .inherited_priority
                != Some(1)
            {
                return Err("priority inheritance not recorded".into());
            }

            // Fault lock owner (thread 1) -> lock aborted, PI cleared, queued siblings woken with fault,
            // and reacquisition STRICTLY FORBIDDEN!
            rt.inject_component_fault(inst, 1, ComponentFaultKind::Panic, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let l_after = rt.lock(77).map_err(|e| format!("{e:?}"))?;
            let t2 = rt.thread(2).map_err(|e| format!("{e:?}"))?;
            let t3 = rt.thread(3).map_err(|e| format!("{e:?}"))?;
            if !l_after.aborted
                || l_after.owner_thread.is_some()
                || l_after.inherited_priority.is_some()
                || !t2.woken_with_fault
                || !t3.woken_with_fault
                || rt.lock_acquire_or_wait(77, 2, 2) != Err(ContainmentError::InstanceFaulted)
            {
                return Err(
                    "sleeping lock fault did not wake waiters or forbid reacquisition".into(),
                );
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-b94g\",\"case\":\"{case_id}\",\"waiters_woken\":2,\"pi_cleared\":true,\"reacquire_forbidden\":true}}"
            );
            Ok(())
        }
        "fos-r340-interrupt-bidirectional-stack-pivot-cross-arena-denied" => {
            let mut rt = ContainmentRuntime::new(256);
            let inst_a = rt
                .create_instance(1, 1, 0x1000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inst_b = rt
                .create_instance(2, 2, 0x2000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(10, inst_a, 0x5AFE_C000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Interrupt EVERY bidirectional stack/key pivot step -> returns protected continuation!
            for step in [
                PivotStep::CoreSide,
                PivotStep::SwitchingToComponentStack,
                PivotStep::SwitchingProtectionKey,
                PivotStep::ComponentSide,
                PivotStep::RestoringCoreKey,
                PivotStep::RestoringCoreStack,
            ] {
                let pc = rt
                    .interrupt_pivot(10, step, inst_a)
                    .map_err(|e| format!("{e:?}"))?;
                if pc != 0x5AFE_C000 {
                    return Err("pivot interrupt did not return protected continuation".into());
                }
                // Cross-arena access to inst_b MUST be denied at EVERY pivot step!
                if rt.interrupt_pivot(10, step, inst_b)
                    != Err(ContainmentError::CrossArenaAccessDenied)
                {
                    return Err("cross-arena access allowed during pivot".into());
                }
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-r340\",\"case\":\"{case_id}\",\"pivot_steps_checked\":6,\"cross_arena_denied\":true}}"
            );
            Ok(())
        }
        "fos-d7z2-nested-handler-timeout-during-core-mutation" => {
            let mut rt = ContainmentRuntime::new(256);
            let inst1 = rt
                .create_instance(1, 1, 0x1000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inst2 = rt
                .create_instance(2, 2, 0x2000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(11, inst1, 0xC011, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(22, inst2, 0xC022, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Path A: Nested handler timeout during core mutation that can safely complete ->
            // completes core mutation cleanly (core_state_dirty == false) THEN retires inst1!
            rt.enter_core_mutation(11).map_err(|e| format!("{e:?}"))?;
            rt.expire_nested_handler_during_core(11, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rt.core_state_dirty()
                || rt.instance(inst1).map_err(|e| format!("{e:?}"))?.state != InstanceState::Retired
            {
                return Err(
                    "safe-completion nested timeout exposed dirty state or failed retire".into(),
                );
            }

            // Path B: Unresolvable expiry at core_depth > 0 -> escalates to CoreFaultCrashpack with
            // partial_state_exposed == false!
            rt.enter_core_mutation(22).map_err(|e| format!("{e:?}"))?;
            if rt.expire_nested_handler_during_core(22, false, &mut alloc)
                != Err(ContainmentError::CoreFaultEscalated)
                || rt.core_state_dirty()
                || rt.crashpacks().len() != 1
                || rt.crashpacks()[0].partial_state_exposed
            {
                return Err("core-depth timeout did not escalate cleanly to crashpack".into());
            }
            // Regression: wrong-instance thread in `inject_component_fault` fails closed, and
            // faulting an instance while a sibling thread holds `core_depth > 0` escalates!
            let inst3 = rt
                .create_instance(3, 3, 0x3000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inst4 = rt
                .create_instance(4, 4, 0x4000_0000, 16, 1000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(31, inst3, 0xC031, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(32, inst3, 0xC032, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_thread(41, inst4, 0xC041, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rt.inject_component_fault(inst3, 41, ComponentFaultKind::Panic, &mut alloc)
                != Err(ContainmentError::CrossArenaAccessDenied)
            {
                return Err("cross-instance thread fault was not denied".into());
            }
            rt.enter_core_mutation(32).map_err(|e| format!("{e:?}"))?;
            if rt.inject_component_fault(inst3, 31, ComponentFaultKind::Panic, &mut alloc)
                != Err(ContainmentError::CoreFaultEscalated)
                || rt.core_state_dirty()
            {
                return Err("sibling core_depth > 0 fault did not escalate to crashpack".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-d7z2\",\"case\":\"{case_id}\",\"safe_completion_ok\":true,\"crashpacks\":1,\"partial_state_exposed\":false}}"
            );
            Ok(())
        }
        "fos-elkm-panic-overflow-watchdog-restore-baseline-and-lints" => {
            let mut rt = ContainmentRuntime::new(512);
            let healthy_zone = rt
                .create_instance(99, 99, 0x9000_0000, 32, 5000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let expected_baseline_with_healthy = 512 - 32;

            // Repeated faults across Panic, StackOverflow, and WatchdogExpiry at depth 0:
            // EVERY fault restores exact frame/heap/hold baselines while healthy_zone stays untouched!
            for (idx, kind) in [
                ComponentFaultKind::Panic,
                ComponentFaultKind::StackOverflow,
                ComponentFaultKind::WatchdogExpiry,
            ]
            .iter()
            .enumerate()
            {
                let key = (idx as u16) + 1;
                let inst = rt
                    .create_instance(
                        idx + 1,
                        key,
                        0x1000_0000 * ((idx as u64) + 1),
                        16,
                        1000,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                let tid = 100 + (idx as u64);
                rt.register_thread(tid, inst, 0xD000 + tid, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                rt.acquire_hold(inst, 500 + (idx as u64), 8, true, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                rt.inject_component_fault(inst, tid, *kind, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if rt.current_free_frames() != expected_baseline_with_healthy {
                    return Err(format!("baseline drifted after {kind:?}"));
                }
            }
            if rt
                .instance(healthy_zone)
                .map_err(|e| format!("{e:?}"))?
                .state
                != InstanceState::Active
            {
                return Err("healthy zone affected by sibling component faults".into());
            }

            // Static component lint rejections: seeded recursion, shared mutable static, unbounded loop!
            if check_component_lint(ComponentLintProfile {
                has_recursion: true,
                has_shared_mutable_static: false,
                has_unbounded_loop: false,
            })
            .is_ok()
                || check_component_lint(ComponentLintProfile {
                    has_recursion: false,
                    has_shared_mutable_static: true,
                    has_unbounded_loop: false,
                })
                .is_ok()
                || check_component_lint(ComponentLintProfile {
                    has_recursion: false,
                    has_shared_mutable_static: false,
                    has_unbounded_loop: true,
                })
                .is_ok()
                || check_component_lint(ComponentLintProfile {
                    has_recursion: false,
                    has_shared_mutable_static: false,
                    has_unbounded_loop: false,
                })
                .is_err()
            {
                return Err("component lint gate failed on seeded violations".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-elkm\",\"case\":\"{case_id}\",\"fault_kinds_retired\":3,\"baseline_restored\":true,\"healthy_zone_intact\":true,\"lints_enforced\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc16 case `{other}`")),
    }
}

fn cmd_sec04(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-ifso-private-read-vs-shared-writable-alias-closure" => {
            let mut eng = LabelPolicyEngine::new(1);
            let public_agent = InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE);
            let wide_clear = Clearance {
                max_conf: CAT_REPO_FIRST_PARTY | CAT_SECRET_CRED,
                min_integrity: Integrity::Untrusted,
                allowed_taint: TAINT_EXTERNAL_TEXT | TAINT_PII,
            };
            let narrow_clear = Clearance {
                max_conf: CAT_REPO_FIRST_PARTY, // CANNOT absorb CAT_SECRET_CRED!
                min_integrity: Integrity::Agent,
                allowed_taint: TAINT_NONE,
            };
            // Three-thread S1 alias race:
            // Node 1 (private reader, wide clearance) <-> writable alias <-> Node 2 (shared heap, wide)
            // Node 2 -> readable mapping -> Node 3 (narrow egress sibling that MUST NOT see secret!).
            eng.add_node(1, public_agent, wide_clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            eng.add_node(2, public_agent, wide_clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            eng.add_node(3, public_agent, narrow_clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let e12 = eng
                .add_edge(1, 2, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let e23 = eng
                .add_edge(2, 3, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Node 1 performs a private read of a secret credential (`CAT_SECRET_CRED`)!
            // DEC-61 transitive closure raises Node 1 AND shared writable alias Node 2 to SECRET,
            // AND synchronously cuts edge e23 to narrow Node 3 BEFORE any forbidden publication!
            let secret = InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE);
            let rep = eng
                .private_read_and_propagate(1, secret, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rep.edges_cut != 1
                || eng
                    .node(2)
                    .map_err(|e| format!("{e:?}"))?
                    .effective_label
                    .conf
                    != CAT_SECRET_CRED
                || eng
                    .node(3)
                    .map_err(|e| format!("{e:?}"))?
                    .effective_label
                    .conf
                    != CAT_PUBLIC
                || eng.attempt_publish_on_edge(e12).is_err()
                || eng.attempt_publish_on_edge(e23) != Err(LabelError::FlowDeniedByClearance)
            {
                return Err(format!("DEC-61 alias closure failed: rep={rep:?}"));
            }
            eng.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ifso\",\"case\":\"{case_id}\",\"nodes_raised\":{},\"edges_cut\":{},\"forbidden_publish_blocked\":true}}",
                rep.nodes_raised, rep.edges_cut
            );
            Ok(())
        }
        "fos-yevt-untrusted-ancestry-sink-endorsement-and-mismatch" => {
            let mut eng = LabelPolicyEngine::new(7);
            let untrusted_lbl = InfoLabel::new(
                CAT_REPO_FIRST_PARTY,
                Integrity::Untrusted,
                TAINT_EXTERNAL_TEXT,
            );
            let clear = Clearance {
                max_conf: CAT_REPO_FIRST_PARTY,
                min_integrity: Integrity::Untrusted,
                allowed_taint: TAINT_EXTERNAL_TEXT,
            };
            eng.add_node(1, untrusted_lbl, clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            eng.add_sink(
                SinkPolicy {
                    sink_id: 10,
                    max_conf: CAT_REPO_FIRST_PARTY,
                    min_integrity: Integrity::Vetted,
                    forbidden_taint: TAINT_EXTERNAL_TEXT,
                    allows_endorsement: true,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // 1. Submit untrusted ancestry to sink 10 WITHOUT endorsement -> DENIED, 0 sink outputs!
            let artifact_ok = 0xAA11_BB22_CC33_DD44_u64;
            let artifact_bad = 0x9999_9999_9999_9999_u64;
            if eng.evaluate_sink(1, 10, artifact_ok, None, &mut alloc)
                != Err(LabelError::SinkDeniedUntrustedAncestry)
                || eng.sink_outputs_emitted() != 0
            {
                return Err("untrusted ancestry was not denied at sink".into());
            }

            // 2. Issue scoped endorsement receipt bound to `artifact_ok` & policy_revision=7 (1 use)!
            eng.issue_endorsement(
                EndorsementReceipt {
                    receipt_id: 500,
                    sink_id: 10,
                    artifact_digest: artifact_ok,
                    policy_revision: 7,
                    clears_taint: TAINT_EXTERNAL_TEXT,
                    endorses_to_integrity: Integrity::Vetted,
                    releases_conf: 0,
                    remaining_uses: 1,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // 3. Present receipt 500 with MISMATCHED artifact digest -> DENIED, 0 outputs, receipt NOT burned!
            if eng.evaluate_sink(1, 10, artifact_bad, Some(500), &mut alloc)
                != Err(LabelError::EndorsementArtifactMismatch)
                || eng.sink_outputs_emitted() != 0
            {
                return Err("mismatched artifact endorsement was not refused".into());
            }

            // 4. Present receipt 500 with MATCHING `artifact_ok` -> ALLOWED (exact 1 sink output);
            //    replay reuse of exhausted 1-use receipt -> DENIED!
            eng.evaluate_sink(1, 10, artifact_ok, Some(500), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if eng.sink_outputs_emitted() != 1
                || eng.evaluate_sink(1, 10, artifact_ok, Some(500), &mut alloc)
                    != Err(LabelError::EndorsementBudgetExhausted)
            {
                return Err("scoped endorsement allow or replay exhaustion check failed".into());
            }
            eng.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-yevt\",\"case\":\"{case_id}\",\"untrusted_denied\":true,\"mismatch_denied\":true,\"scoped_endorsement_allowed\":true,\"sink_outputs\":1}}"
            );
            Ok(())
        }
        "fos-gmu0o-19-sec04-oom-audit-gap-and-refusal-preservation" => {
            let mut eng = LabelPolicyEngine::new(11);
            let pub_lbl = InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE);
            let wide_clear = Clearance {
                max_conf: CAT_REPO_FIRST_PARTY | CAT_SECRET_CRED,
                min_integrity: Integrity::Untrusted,
                allowed_taint: TAINT_EXTERNAL_TEXT,
            };
            let narrow_clear = Clearance {
                max_conf: CAT_PUBLIC,
                min_integrity: Integrity::Agent,
                allowed_taint: TAINT_NONE,
            };
            eng.add_node(1, pub_lbl, wide_clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            eng.add_node(2, pub_lbl, narrow_clear, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            eng.add_sink(
                SinkPolicy {
                    sink_id: 20,
                    max_conf: CAT_PUBLIC,
                    min_integrity: Integrity::Agent,
                    forbidden_taint: TAINT_EXTERNAL_TEXT,
                    allows_endorsement: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Exhaust budget at every label decision (allowed & refused):
            // 1. Refused clearance propagation under OOM -> still refuses, bumps refused_propagation + seq!
            let secret = InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE);
            if eng.private_read_and_propagate(2, secret, &mut AllocBudget::fail_on(1))
                != Err(LabelError::FlowDeniedByClearance)
            {
                return Err("clearance violation did not refuse under OOM".into());
            }
            // 2. Allowed propagation under OOM -> raises label, bumps allowed_propagation + seq!
            let _rep = eng
                .private_read_and_propagate(1, secret, &mut AllocBudget::fail_on(1))
                .map_err(|e| format!("{e:?}"))?;
            // 3. Refused sink under OOM -> still denies confidentiality, 0 outputs, bumps refused_sink + seq!
            if eng.evaluate_sink(1, 20, 0x1234, None, &mut AllocBudget::fail_on(1))
                != Err(LabelError::SinkDeniedConfidentiality)
                || eng.sink_outputs_emitted() != 0
            {
                return Err("confidentiality sink refusal did not hold under OOM".into());
            }
            // 4. Allowed sink under OOM -> fails closed with OutOfMemory, 0 outputs, bumps refused_sink + seq!
            if eng.evaluate_sink(2, 20, 0x5678, None, &mut AllocBudget::fail_on(1))
                != Err(LabelError::OutOfMemory)
                || eng.sink_outputs_emitted() != 0
            {
                return Err("allowed sink did not fail closed under audit OOM".into());
            }
            let lost = eng.lost_audit_counts();
            if lost.refused_propagation != 1
                || lost.allowed_propagation != 1
                || lost.refused_sink != 2
                || lost.total() != 4
                || eng.next_audit_seq() != 5
            {
                return Err(format!(
                    "unexpected OOM lost counts {lost:?} / next_seq={}",
                    eng.next_audit_seq()
                ));
            }
            // 5. Restore budget -> allowed sink succeeds and its record seq == 5 exposes the 4-record gap!
            eng.evaluate_sink(2, 20, 0x5678, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if eng.sink_outputs_emitted() != 1
                || eng.audit_log().len() != 1
                || eng.audit_log()[0].seq != 5
            {
                return Err(format!(
                    "expected recovered seq==5 after 4 lost decisions, got {:?}",
                    eng.audit_log()
                ));
            }
            eng.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.19\",\"case\":\"{case_id}\",\"refusals_preserved\":true,\"oom_allowed_sink_failed_closed\":true,\"lost_total\":{},\"recovered_seq\":{},\"next_seq\":{}}}",
                lost.total(),
                eng.audit_log()[0].seq,
                eng.next_audit_seq()
            );
            Ok(())
        }
        other => Err(format!("unknown sec04 case `{other}`")),
    }
}

fn cmd_nuc09(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(10, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(VmoKind::Anonymous, 401, 2, 10, 1, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Open a writable handle BEFORE sealing to prove even pre-existing aliases cannot write/truncate!
            let pre_seal_h = pc
                .open_handle(vmo, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let orig = b"SEALED-IMMUTABLE-PAYLOAD";
            pc.write_via_handle(pre_seal_h, 0, 0, orig, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let charged_before = pc.zone(10).map_err(|e| format!("{e:?}"))?.frames_charged;

            pc.seal_anonymous(vmo).map_err(|e| format!("{e:?}"))?;
            // Writable alias open on sealed VMO MUST fail; pre-seal handle write & truncate MUST fail!
            if pc.open_handle(vmo, true, true, false, &mut alloc)
                != Err(CacheError::SealedImmutable)
                || pc.write_via_handle(pre_seal_h, 0, 0, b"CORRUPTED", &mut alloc)
                    != Err(CacheError::SealedImmutable)
                || pc.truncate_via_handle(pre_seal_h, 1) != Err(CacheError::SealedImmutable)
            {
                return Err("sealed alias allowed write or truncate".into());
            }
            let ro_h = pc
                .open_handle(vmo, false, false, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (_, bytes) = pc.read_via_handle(ro_h, 0).map_err(|e| format!("{e:?}"))?;
            let charged_after = pc.zone(10).map_err(|e| format!("{e:?}"))?.frames_charged;
            if &bytes[..orig.len()] != orig || charged_after != charged_before || charged_after != 1
            {
                return Err("sealed bytes corrupted or home attribution lost".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-4izm\",\"case\":\"{case_id}\",\"write_refused\":true,\"truncate_refused\":true,\"home_frames_preserved\":{charged_after}}}"
            );
            Ok(())
        }
        "fos-unu8-remount-reused-object-reject-stale-pager-reply" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen1 = pc
                .register_mount(7, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let v1 = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 7,
                        mount_gen: mgen1,
                        inode_id: 99,
                    },
                    99,
                    2,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let obj_gen1 = pc.vmo(v1).map_err(|e| format!("{e:?}"))?.object_gen;
            let FaultAction::IssuePagerIpc(req_old) = pc
                .begin_page_fault(v1, 0, 1001, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected IssuePagerIpc".into());
            };
            // Remount mount 7 (bumping mount_gen) and reuse the SAME object number 99!
            let mgen2 = pc.remount(7).map_err(|e| format!("{e:?}"))?;
            let v2 = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 7,
                        mount_gen: mgen2,
                        inode_id: 99,
                    },
                    99,
                    2,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let FaultAction::IssuePagerIpc(req_new) = pc
                .begin_page_fault(v2, 0, 1002, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected second IssuePagerIpc".into());
            };
            // Deliver stale pager reply for old mount/object generation to BOTH req_old AND req_new!
            let stale_bytes = [0xDE; CACHE_PAGE_BYTES];
            let old_fill = pc.deliver_pager_fill(req_old, 99, obj_gen1, mgen1, stale_bytes);
            let new_fill = pc.deliver_pager_fill(req_new, 99, obj_gen1, mgen1, stale_bytes);
            if old_fill != Err(CacheError::StalePagerGeneration)
                || new_fill != Err(CacheError::StalePagerGeneration)
            {
                return Err("stale pager reply was not rejected before mapping".into());
            }
            // Fresh request on v2 can now be filled ONLY with exact current (object_id, obj_gen2, mgen2)!
            let FaultAction::IssuePagerIpc(req_fresh) = pc
                .begin_page_fault(v2, 0, 1003, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected fresh IssuePagerIpc".into());
            };
            let obj_gen2 = pc.vmo(v2).map_err(|e| format!("{e:?}"))?.object_gen;
            let good_bytes = [0x42; CACHE_PAGE_BYTES];
            pc.deliver_pager_fill(req_fresh, 99, obj_gen2, mgen2, good_bytes)
                .map_err(|e| format!("{e:?}"))?;
            let h2 = pc
                .open_handle(v2, false, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (_, got) = pc.read_via_handle(h2, 0).map_err(|e| format!("{e:?}"))?;
            if got != good_bytes {
                return Err("fresh page contents mismatch".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-unu8\",\"case\":\"{case_id}\",\"stale_rejected\":{},\"mount_gen\":{mgen2},\"fresh_ok\":{},\"old_fill\":\"{:?}\",\"new_fill\":\"{:?}\",\"fresh_byte\":{}}}",
                old_fill.is_err() && new_fill.is_err(),
                got == good_bytes,
                old_fill.unwrap_err(),
                new_fill.unwrap_err(),
                got[0]
            );
            Ok(())
        }
        "fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 50,
                    },
                    50,
                    2,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let ogen = pc.vmo(vmo).map_err(|e| format!("{e:?}"))?.object_gen;
            // Two concurrent waiters fault on the SAME missing page -> coalesced into ONE pager IPC!
            let FaultAction::IssuePagerIpc(req1) = pc
                .begin_page_fault(vmo, 0, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("first fault did not issue pager IPC".into());
            };
            let FaultAction::Coalesced(req2) = pc
                .begin_page_fault(vmo, 0, 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("second fault did not coalesce".into());
            };
            if req1 != req2 || pc.pager_ipc_issued() != 1 || pc.max_lock_depth_across_ipc() != 0 {
                return Err("fault coalescing or lock-free IPC invariant violated".into());
            }
            // Cancel waiter 10 -> surviving waiter 20 STILL completes cleanly when pager replies!
            pc.cancel_fault_waiter(10).map_err(|e| format!("{e:?}"))?;
            let payload = [0x77; CACHE_PAGE_BYTES];
            let fid = pc
                .deliver_pager_fill(req1, 50, ogen, mgen, payload)
                .map_err(|e| format!("{e:?}"))?;
            if pc.waiter_state(10).map_err(|e| format!("{e:?}"))? != WaiterState::Cancelled
                || pc.waiter_state(20).map_err(|e| format!("{e:?}"))? != WaiterState::Completed(fid)
            {
                return Err("waiter cancellation broke surviving waiter".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-5njt\",\"case\":\"{case_id}\",\"pager_ipcs\":1,\"max_lock_depth_across_ipc\":0,\"surviving_waiter_ok\":true}}"
            );
            Ok(())
        }
        "fos-zr6d-shared-mapping-and-descriptor-single-cache-frame" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 60,
                    },
                    60,
                    2,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let shared_map = pc
                .open_handle(vmo, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let fd_reader = pc
                .open_handle(vmo, false, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc.write_via_handle(shared_map, 0, 0, b"VERSION-ONE", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Fork a private COW copy BEFORE second write -> private COW keeps VERSION-ONE!
            let cow = pc
                .fork_private_cow(vmo, 0, 1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let cow_h = pc
                .open_handle(cow, false, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Modify shared mapping -> descriptor reader observes exact SAME frame_id & VERSION-TWO!
            pc.write_via_handle(shared_map, 0, 0, b"VERSION-TWO", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (f_map, b_map) = pc
                .read_via_handle(shared_map, 0)
                .map_err(|e| format!("{e:?}"))?;
            let (f_fd, b_fd) = pc
                .read_via_handle(fd_reader, 0)
                .map_err(|e| format!("{e:?}"))?;
            let (f_cow, b_cow) = pc.read_via_handle(cow_h, 0).map_err(|e| format!("{e:?}"))?;
            if f_map != f_fd
                || &b_fd[..11] != b"VERSION-TWO"
                || b_map != b_fd
                || f_cow == f_map
                || &b_cow[..11] != b"VERSION-ONE"
            {
                return Err("page cache coherence or COW isolation violated".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-zr6d\",\"case\":\"{case_id}\",\"single_frame_id\":{f_map},\"coherent\":true,\"cow_isolated\":true}}"
            );
            Ok(())
        }
        "fos-a5k7-redirty-during-stalled-writeback-preserves-successor" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 70,
                    },
                    70,
                    2,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h = pc
                .open_handle(vmo, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc.write_via_handle(h, 0, 0, b"GEN-1-BYTES", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb1 = pc
                .begin_writeback(vmo, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Redirty SAME page while wb1 is stalled in flight!
            pc.write_via_handle(h, 0, 0, b"GEN-2-BYTES", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Frozen image inside wb1 MUST still be GEN-1-BYTES!
            if &pc
                .writeback(wb1)
                .map_err(|e| format!("{e:?}"))?
                .frozen_bytes[..11]
                != b"GEN-1-BYTES"
            {
                return Err("frozen writeback image mutated on redirty".into());
            }
            // Completing old wb1 MUST NOT clear dirty state of GEN-2!
            let out1 = pc
                .complete_writeback(wb1, true)
                .map_err(|e| format!("{e:?}"))?;
            let (fid, cur_bytes) = pc.read_via_handle(h, 0).map_err(|e| format!("{e:?}"))?;
            let f_after_wb1 = pc.frame(fid).map_err(|e| format!("{e:?}"))?;
            if out1 != WritebackOutcome::RedirtiedPreserved
                || !f_after_wb1.dirty
                || f_after_wb1.dirty_gen != 2
                || &cur_bytes[..11] != b"GEN-2-BYTES"
            {
                return Err("old writeback ACK cleared second dirty generation".into());
            }
            // Second writeback covering GEN-2 cleanly discharges dirty state!
            let wb2 = pc
                .begin_writeback(vmo, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let out2 = pc
                .complete_writeback(wb2, true)
                .map_err(|e| format!("{e:?}"))?;
            if out2 != WritebackOutcome::Cleaned
                || pc.frame(fid).map_err(|e| format!("{e:?}"))?.dirty
            {
                return Err("second writeback failed to clean GEN-2".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-a5k7\",\"case\":\"{case_id}\",\"frozen_stable\":true,\"redirty_preserved\":true,\"second_wb_cleaned\":true}}"
            );
            Ok(())
        }
        "fos-ivw8-out-of-order-writeback-withholds-sync-until-prefix" => {
            let mut pc =
                PageCacheRuntime::try_new(16, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 80,
                    },
                    80,
                    4,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h = pc
                .open_handle(vmo, true, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ep1 = pc
                .write_via_handle(h, 0, 0, b"FIRST-WRITE", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ep2 = pc
                .write_via_handle(h, 1, 0, b"SECOND-WRITE", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb_first = pc
                .begin_writeback(vmo, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb_second = pc
                .begin_writeback(vmo, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Complete LATER write (ep2) BEFORE predecessor (ep1) -> durable_epoch MUST stay 0!
            pc.complete_writeback(wb_second, true)
                .map_err(|e| format!("{e:?}"))?;
            if pc.vmo(vmo).map_err(|e| format!("{e:?}"))?.durable_epoch != 0
                || pc.sync_via_handle(h, ep2) != Err(CacheError::PrefixNotYetDurable)
            {
                return Err("sync succeeded before predecessor write became durable".into());
            }
            // Now complete predecessor (ep1) -> durable_epoch jumps atomically to ep2!
            pc.complete_writeback(wb_first, true)
                .map_err(|e| format!("{e:?}"))?;
            let synced = pc.sync_via_handle(h, ep2).map_err(|e| format!("{e:?}"))?;
            if ep1 != 1 || ep2 != 2 || synced != 2 {
                return Err("contiguous durable prefix did not advance after predecessor".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ivw8\",\"case\":\"{case_id}\",\"out_of_order_withheld\":true,\"durable_epoch\":{synced}}}"
            );
            Ok(())
        }
        "fos-ejlt-truncate-revoke-pinned-frame-fenced-no-reuse" => {
            let mut pc =
                PageCacheRuntime::try_new(8, 2, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 8, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 90,
                    },
                    90,
                    2,
                    1,
                    1,
                    true, // NO_DUMP -> must scrub on final release!
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h = pc
                .open_handle(vmo, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc.write_via_handle(h, 1, 0, b"PINNED-SENSITIVE", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let pinned_fid = pc.pin_frame(vmo, 1).map_err(|e| format!("{e:?}"))?;

            // Truncate past page 1 AND revoke while frame is still pinned!
            let q1 = pc.truncate_via_handle(h, 1).map_err(|e| format!("{e:?}"))?;
            let _ = pc.revoke_vmo(vmo).map_err(|e| format!("{e:?}"))?;
            if q1 != 1
                || pc.read_via_handle(h, 1) != Err(CacheError::AccessFenced)
                || pc
                    .frame(pinned_fid)
                    .map_err(|e| format!("{e:?}"))?
                    .lifecycle
                    != FrameLifecycle::QuarantinedPinned
                || pc.free_frame_count() != 7
            {
                return Err("pinned truncated frame was not fenced and quarantined".into());
            }
            // Even under reclaim pressure, pinned quarantined frame MUST NOT be reused!
            // No other frame is in use, so there is nothing to reclaim.
            if pc.reclaim_under_pressure_zero_alloc(8, &mut AllocBudget::fail_on(1))
                != Err(CacheError::NoEvictableFrames)
            {
                return Err("reclaim with only a pinned frame in use was not refused".into());
            }
            if pc
                .frame(pinned_fid)
                .map_err(|e| format!("{e:?}"))?
                .lifecycle
                != FrameLifecycle::QuarantinedPinned
            {
                return Err("quarantined pinned frame was reused before unpin".into());
            }
            // Once final pin retires, frame is scrubbed and returned to free list!
            let freed = pc.unpin_frame(pinned_fid).map_err(|e| format!("{e:?}"))?;
            if !freed
                || pc.free_frame_count() != 8
                || pc.scrubbed_frames() != 1
                || pc
                    .frame(pinned_fid)
                    .map_err(|e| format!("{e:?}"))?
                    .lifecycle
                    != FrameLifecycle::Free
            {
                return Err("unpinned quarantined frame was not scrubbed and freed".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            // Regression: failed writeback on an already-quarantined frame with pin_count == 0
            // MUST release the frame back to Free instead of permanently leaking it!
            let mut pc2 =
                PageCacheRuntime::try_new(4, 2, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc2.register_zone(1, 4, 4, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mg2 = pc2
                .register_mount(1, 4, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let v2 = pc2
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mg2,
                        inode_id: 91,
                    },
                    91,
                    2,
                    1,
                    1,
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h2 = pc2
                .open_handle(v2, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc2.write_via_handle(h2, 1, 0, b"INFLIGHT-WB", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb2 = pc2
                .begin_writeback(v2, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc2
                .truncate_via_handle(h2, 1)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc2
                .complete_writeback(wb2, false)
                .map_err(|e| format!("{e:?}"))?;
            if pc2.free_frame_count() != 4 {
                return Err("quarantined frame leaked after failed writeback".into());
            }
            pc2.verify_invariants().map_err(|e| format!("{e:?}"))?;

            // Regression: truncating a dirty PagerBacked page must clear its pending epoch_write
            // (so fsync on surviving pages does not deadlock forever) AND invalidate pending pager
            // fills for truncated pages (so a later extend cannot resurrect pre-truncate bytes)!
            let mut pc3 =
                PageCacheRuntime::try_new(4, 2, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc3.register_zone(1, 4, 4, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mg3 = pc3
                .register_mount(1, 4, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let v3 = pc3
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mg3,
                        inode_id: 92,
                    },
                    92,
                    3,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h3 = pc3
                .open_handle(v3, true, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ep_p0 = pc3
                .write_via_handle(h3, 0, 0, b"KEEP", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ep_p1 = pc3
                .write_via_handle(h3, 1, 0, b"DROP", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let FaultAction::IssuePagerIpc(stale_req) = pc3
                .begin_page_fault(v3, 2, 77, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected IssuePagerIpc for missing page 2".into());
            };
            // Shrink to 1 page: drops dirty page 1 and invalidates pending pager fill for page 2.
            let _ = pc3
                .truncate_via_handle(h3, 1)
                .map_err(|e| format!("{e:?}"))?;
            // Page 0 is still dirty so fsync MUST still wait on page 0 until page 0 is flushed.
            if pc3.sync_via_handle(h3, ep_p0) != Err(CacheError::PrefixNotYetDurable) {
                return Err("truncate erroneously made surviving dirty page 0 durable".into());
            }
            let wb3 = pc3
                .begin_writeback(v3, 0, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .complete_writeback(wb3, true)
                .map_err(|e| format!("{e:?}"))?;
            // Once page 0 is durable, durable_epoch must advance through truncated ep_p1!
            if pc3.sync_via_handle(h3, ep_p1) != Ok(ep_p1) {
                return Err("fsync deadlocked on truncated dirty page epoch".into());
            }
            // Extend back to 3 pages: pre-truncate pending pager fill for page 2 MUST stay rejected!
            let _ = pc3
                .truncate_via_handle(h3, 3)
                .map_err(|e| format!("{e:?}"))?;
            if pc3
                .deliver_pager_fill(stale_req, 92, 1, mg3, [0xEE; CACHE_PAGE_BYTES])
                .is_ok()
            {
                return Err("stale pre-truncate pager fill resurrected data after extend".into());
            }
            // Regression A: delayed pager fill arriving after a concurrent write + clean writeback
            // MUST NOT overwrite the committed bytes in the live cache frame!
            let FaultAction::IssuePagerIpc(race_req) = pc3
                .begin_page_fault(v3, 2, 78, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected IssuePagerIpc for page 2 race".into());
            };
            let _ep_race = pc3
                .write_via_handle(h3, 2, 0, b"COMMITTED-DATA", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb_race = pc3
                .begin_writeback(v3, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .complete_writeback(wb_race, true)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .deliver_pager_fill(race_req, 92, 1, mg3, [0xDD; CACHE_PAGE_BYTES])
                .map_err(|e| format!("{e:?}"))?;
            let (_, after_fill) = pc3.read_via_handle(h3, 2).map_err(|e| format!("{e:?}"))?;
            if &after_fill[..14] != b"COMMITTED-DATA" {
                return Err("delayed pager fill clobbered committed cleaned cache frame".into());
            }

            // Regression B: completing a stale writeback on a QuarantinedPinned frame after
            // shrink-then-extend MUST NOT mark a fresh post-extend dirty write durable!
            let _ep_old = pc3
                .write_via_handle(h3, 1, 0, b"OLD-P1", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let wb_old = pc3
                .begin_writeback(v3, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .truncate_via_handle(h3, 1)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .truncate_via_handle(h3, 2)
                .map_err(|e| format!("{e:?}"))?;
            let ep_new = pc3
                .write_via_handle(h3, 1, 0, b"NEW-P1", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .complete_writeback(wb_old, true)
                .map_err(|e| format!("{e:?}"))?;
            if pc3.sync_via_handle(h3, ep_new) != Err(CacheError::PrefixNotYetDurable) {
                return Err(
                    "stale quarantined writeback falsely marked post-extend dirty write durable"
                        .into(),
                );
            }
            let wb_new = pc3
                .begin_writeback(v3, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = pc3
                .complete_writeback(wb_new, true)
                .map_err(|e| format!("{e:?}"))?;
            if pc3.sync_via_handle(h3, ep_new) != Ok(ep_new) {
                return Err("fresh writeback did not advance durable_epoch".into());
            }
            pc3.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ejlt\",\"case\":\"{case_id}\",\"quarantined\":true,\"scrubbed\":true,\"free_restored\":8}}"
            );
            Ok(())
        }
        "fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed" => {
            // 6 total frames: 1 SealedAnonymous frame + 5 dirty PagerBacked frames -> 0 free frames!
            let mut pc =
                PageCacheRuntime::try_new(6, 4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            pc.register_zone(1, 6, 6, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mgen = pc
                .register_mount(1, 6, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sealed_vmo = pc
                .create_vmo(VmoKind::Anonymous, 500, 1, 1, 1, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sh = pc
                .open_handle(sealed_vmo, true, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc.write_via_handle(sh, 0, 0, b"PRESERVE-SEALED-ANON", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            pc.seal_anonymous(sealed_vmo)
                .map_err(|e| format!("{e:?}"))?;

            let file_vmo = pc
                .create_vmo(
                    VmoKind::PagerBacked {
                        mount_id: 1,
                        mount_gen: mgen,
                        inode_id: 501,
                    },
                    501,
                    5,
                    1,
                    1,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let fh = pc
                .open_handle(file_vmo, true, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            for p in 0..5u64 {
                pc.write_via_handle(fh, p, 0, &[0xA0 + p as u8; 8], &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            if pc.free_frame_count() != 0 {
                return Err("expected 0 free frames at saturation".into());
            }
            // Deny ALL heap allocations (`AllocBudget::fail_on(1)`) and drain dirty RAM via preallocated reserve!
            let mut zero_budget = AllocBudget::fail_on(1);
            let err = |e: CacheError| format!("{e:?}");
            // The four slots take four dirty pages, and a second call has to wait for them.
            let staged = pc
                .reclaim_under_pressure_zero_alloc(5, &mut zero_budget)
                .map_err(err)?;
            let when_full = pc.reclaim_under_pressure_zero_alloc(5, &mut zero_budget);
            let sync_unwritten = pc.sync_via_handle(fh, 1);
            // The pager writes them; the first write fails.
            let mut written = Vec::new();
            for slot in 0..4 {
                let image = pc.staged_writeback(slot).ok_or("a slot holds no write")?;
                written.push((image.page_index, image.frozen_bytes[0]));
                pc.complete_staged_writeback(slot, slot != 0).map_err(err)?;
            }
            let sync_failed = pc.sync_via_handle(fh, 1);
            let (_, kept) = pc.read_via_handle(fh, 0).map_err(err)?;
            // The three clean pages go, the failed one and the fifth are written, then those go.
            let second = pc
                .reclaim_under_pressure_zero_alloc(5, &mut zero_budget)
                .map_err(err)?;
            for slot in 0..second.reserve_slots_used {
                pc.complete_staged_writeback(slot, true).map_err(err)?;
            }
            let third = pc
                .reclaim_under_pressure_zero_alloc(5, &mut zero_budget)
                .map_err(err)?;
            let sync_written = pc.sync_via_handle(fh, 5);
            let ro_sealed = pc
                .open_handle(sealed_vmo, false, false, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (_, sealed_bytes) = pc
                .read_via_handle(ro_sealed, 0)
                .map_err(|e| format!("{e:?}"))?;
            if pc.free_frame_count() != 5 || &sealed_bytes[..20] != b"PRESERVE-SEALED-ANON" {
                return Err(format!("zero-alloc saturation reclaim failed: {third:?}"));
            }
            // Attempting to reclaim the last (SealedAnonymous) frame MUST refuse with NoEvictableFrames!
            if pc.reclaim_under_pressure_zero_alloc(6, &mut zero_budget)
                != Err(CacheError::NoEvictableFrames)
            {
                return Err("reclaim evicted SealedAnonymous frame".into());
            }
            pc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let calls = [staged, second, third];
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-fu4x\",\"case\":\"{case_id}\",\"frames_reclaimed\":{:?},\"slots_used\":{:?},\"heap_alloc_bytes\":{},\"sealed_anon_preserved\":{},\"when_full\":\"{when_full:?}\",\"written\":\"{written:?}\",\"kept\":{},\"sync\":\"{:?}\"}}",
                calls.map(|c| c.frames_reclaimed),
                calls.map(|c| c.reserve_slots_used),
                calls.iter().map(|c| c.heap_alloc_bytes).sum::<usize>(),
                third.sealed_anon_preserved,
                kept[0],
                [sync_unwritten, sync_failed, sync_written],
            );
            Ok(())
        }
        other => Err(format!("unknown nuc09 case `{other}`")),
    }
}

fn mk_warden_proposal(
    family: EffectFamily,
    class: WardenEffectClass,
    session_id: u64,
    target: ResolvedTarget,
    op_key_byte: u8,
    has_compensation: bool,
    deadline_ns: u64,
) -> EffectProposal {
    EffectProposal {
        identity: EffectIdentity {
            family,
            class,
            session_principal: 42,
            session_id,
            zone_id: 7,
            execution: ExecutionProvenance {
                principal_generation: 3,
                manifest_digest: [0xAB; 32],
                execution_generation: 1,
                full_coverage: true,
            },
            target,
            commitment: EffectCommitment::FrozenEffect {
                payload_digest: [0xCD; 32],
                payload_size: 256,
            },
            broker_id: 9,
            contract_version: 1,
        },
        context: DecisionContext {
            region_id: 1,
            trace_id: 100,
            effective_label_conf: 0x01,
            effective_label_taint: 0,
            qty_bytes: 256,
            qty_calls: 1,
            qty_cost: 5,
            operation_key: [op_key_byte; 32],
            has_compensation,
            deadline_ns,
            policy_epoch: 11,
            decision_snapshot_seq: 1,
        },
    }
}

fn cmd_sec03(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-5uid-changed-inode-behind-unchanged-path-invalidates-review" => {
            let prop_a = mk_warden_proposal(
                EffectFamily::FsPromote,
                WardenEffectClass::R3,
                100,
                ResolvedTarget::FsInode {
                    mount_id: 1,
                    inode_id: 500,
                    inode_gen: 1,
                    display_path_hash: 0x5555_AAAA,
                },
                1,
                false,
                10_000,
            );
            // Unchanged display_path_hash, DIFFERENT resolved inode_id (501 vs 500)!
            let prop_b = mk_warden_proposal(
                EffectFamily::FsPromote,
                WardenEffectClass::R3,
                100,
                ResolvedTarget::FsInode {
                    mount_id: 1,
                    inode_id: 501,
                    inode_gen: 1,
                    display_path_hash: 0x5555_AAAA,
                },
                2,
                false,
                10_000,
            );
            let h_a = compute_identity_hash(&prop_a.identity);
            let h_b = compute_identity_hash(&prop_b.identity);
            if h_a == h_b {
                return Err("changed inode produced identical identity_hash".into());
            }
            let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
            eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            let recv = IndependentReceiver::new();
            // Approve ONLY prop_a (inode 500)!
            eng.register_approval_grant(
                ApprovalGrant {
                    grant_id: 1,
                    approval_id: 700,
                    identity_hash: h_a,
                    session_principal: 42,
                    session_id: 100,
                    zone_id: 7,
                    broker_id: 9,
                    policy_epoch: 11,
                    principal_generation: 3,
                    execution_generation: 1,
                    max_uses: 1,
                    uses_remaining: 1,
                    max_bytes: 1024,
                    bytes_remaining: 1024,
                    max_cost: 100,
                    cost_remaining: 100,
                    expires_ns: 20_000,
                    human_signed_display_verified: true,
                    revoked: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Presenting prop_b (inode 501 behind unchanged path) MUST invalidate prior review!
            if eng.reserve_permit_and_intent(&prop_b, 500, &mut alloc)
                != Err(WardenError::IdentityHashMismatch)
                || !recv.dispatches().is_empty()
                || !eng.permits().is_empty()
            {
                return Err("changed inode behind unchanged path was not rejected".into());
            }
            eng.verify_invariants(&recv).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-5uid\",\"case\":\"{case_id}\",\"distinct_identity_hash\":true,\"prior_review_invalidated\":true,\"receiver_dispatches\":0}}"
            );
            Ok(())
        }
        "fos-1jj0-sibling-session-staging-scope-and-admin-standing-refused" => {
            let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
            eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            let recv = IndependentReceiver::new();

            // 1. Constitutional ban (`FOS-INV-39`): `control.admin` standing grant MUST be refused!
            let admin_standing = StandingGrant {
                grant_id: 99,
                family: EffectFamily::ControlAdmin,
                broker_id: 9,
                session_principal: 42,
                session_id: 100,
                zone_id: 7,
                repo_scope_filter: None,
                max_conf: 0xFF,
                forbidden_taint: 0,
                policy_epoch: 11,
                principal_generation: 3,
                requires_full_coverage: true,
                max_uses: 10,
                uses_remaining: 10,
                max_bytes: SCENARIO_GRANT_MAX_BYTES,
                bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
                max_cost: 100,
                cost_remaining: 100,
                expires_ns: 20_000,
                revoked: false,
            };
            if eng.register_standing_grant(admin_standing, &mut alloc)
                != Err(WardenError::ControlAdminStandingForbidden)
            {
                return Err("control.admin standing grant was not forbidden".into());
            }

            // 2. Approved grant for session 100 reused under sibling session 200 with identical proposal!
            let prop_s100 = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R3,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::MainBranch,
                    ref_name_hash: 0x1111,
                    expected_old_oid: 1,
                    target_new_oid: 2,
                },
                10,
                false,
                10_000,
            );
            let mut prop_s200 = prop_s100;
            prop_s200.identity.session_id = 200;
            // Register approval bound to prop_s200's identity hash BUT owned by session 100
            // (or test identical target under sibling session: identity_hash binds session_id, AND
            // even if an attacker replays an approval grant whose identity_hash matches, session_id mismatch rejects!)
            let h_s200 = compute_identity_hash(&prop_s200.identity);
            eng.register_approval_grant(
                ApprovalGrant {
                    grant_id: 10,
                    approval_id: 710,
                    identity_hash: h_s200,
                    session_principal: 42,
                    session_id: 100, // approved for session 100 ONLY!
                    zone_id: 7,
                    broker_id: 9,
                    policy_epoch: 11,
                    principal_generation: 3,
                    execution_generation: 1,
                    max_uses: 1,
                    uses_remaining: 1,
                    max_bytes: 1024,
                    bytes_remaining: 1024,
                    max_cost: 100,
                    cost_remaining: 100,
                    expires_ns: 20_000,
                    human_signed_display_verified: true,
                    revoked: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            if eng.reserve_permit_and_intent(&prop_s200, 500, &mut alloc)
                != Err(WardenError::SessionMismatch)
            {
                return Err(
                    "sibling session grant reuse was not rejected before permit creation".into(),
                );
            }

            // 3. Staging-only standing grant MUST refuse a main-branch request before any effect escapes!
            eng.register_standing_grant(
                StandingGrant {
                    grant_id: 11,
                    family: EffectFamily::RepoPublish,
                    broker_id: 9,
                    session_principal: 42,
                    session_id: 300,
                    zone_id: 7,
                    repo_scope_filter: Some(RepoRefScope::Staging),
                    max_conf: 0x0F,
                    forbidden_taint: 0xFF,
                    policy_epoch: 11,
                    principal_generation: 3,
                    requires_full_coverage: true,
                    max_uses: 5,
                    uses_remaining: 5,
                    max_bytes: SCENARIO_GRANT_MAX_BYTES,
                    bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
                    max_cost: 100,
                    cost_remaining: 100,
                    expires_ns: 20_000,
                    revoked: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let main_req = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R2,
                300,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::MainBranch,
                    ref_name_hash: 0x2222,
                    expected_old_oid: 1,
                    target_new_oid: 2,
                },
                11,
                true,
                10_000,
            );
            if eng.reserve_permit_and_intent(&main_req, 500, &mut alloc)
                != Err(WardenError::ScopeSubstitutionDenied)
                || !eng.permits().is_empty()
            {
                return Err(
                    "staging-only grant allowed main-branch request or minted permit".into(),
                );
            }
            eng.verify_invariants(&recv).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-1jj0\",\"case\":\"{case_id}\",\"sibling_session_rejected\":true,\"staging_refused_main\":true,\"control_admin_standing_banned\":true,\"permits_created_on_denied\":0}}"
            );
            Ok(())
        }
        "fos-vnws-withheld-witness-sync-zero-external-releases-to-deadline" => {
            let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
            eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            let mut recv = IndependentReceiver::new();
            eng.register_standing_grant(
                StandingGrant {
                    grant_id: 20,
                    family: EffectFamily::RepoPublish,
                    broker_id: 9,
                    session_principal: 42,
                    session_id: 100,
                    zone_id: 7,
                    repo_scope_filter: Some(RepoRefScope::Staging),
                    max_conf: 0x0F,
                    forbidden_taint: 0xFF,
                    policy_epoch: 11,
                    principal_generation: 3,
                    requires_full_coverage: true,
                    max_uses: 2,
                    uses_remaining: 2,
                    max_bytes: SCENARIO_GRANT_MAX_BYTES,
                    bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
                    max_cost: 100,
                    cost_remaining: 100,
                    expires_ns: 5_000,
                    revoked: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let staging_req = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R2,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::Staging,
                    ref_name_hash: 0x3333,
                    expected_old_oid: 1,
                    target_new_oid: 2,
                },
                20,
                true,
                5_000,
            );
            let RetryResolution::FreshReservation { permit_id, .. } = eng
                .reserve_permit_and_intent(&staging_req, 1_000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected fresh reservation".into());
            };
            // Withhold covering Witness Sync -> dispatch MUST fail with IntentNotDurable right up to deadline!
            let r_mid =
                eng.broker_dispatch(permit_id, 9, 3_000, false, 9_000, &mut recv, &mut alloc);
            // Advance past deadline (5_001 > 5_000) -> expires UNSPENT with ZERO external releases!
            let r_exp =
                eng.broker_dispatch(permit_id, 9, 5_001, false, 9_000, &mut recv, &mut alloc);
            if r_mid != Err(WardenError::IntentNotDurable)
                || r_exp != Err(WardenError::PermitExpiredOrRevoked)
                || !recv.dispatches().is_empty()
                || !eng.receipts().is_empty()
            {
                return Err(format!(
                    "withheld Witness Sync leaked dispatch: mid={r_mid:?} exp={r_exp:?}"
                ));
            }
            eng.verify_invariants(&recv).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-vnws\",\"case\":\"{case_id}\",\"intent_withheld_refused\":{},\"expired_unspent\":{},\"receiver_dispatches\":{},\"receipts\":{},\"before_sync\":\"{:?}\",\"after_expiry\":\"{:?}\"}}",
                r_mid.is_err(),
                r_exp.is_err(),
                recv.dispatches().len(),
                eng.receipts().len(),
                r_mid.unwrap_err(),
                r_exp.unwrap_err()
            );
            Ok(())
        }
        "fos-bzti-lost-reply-unknown-and-conflicting-retry-rejected" => {
            let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
            eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            let mut recv = IndependentReceiver::new();
            eng.register_standing_grant(
                StandingGrant {
                    grant_id: 30,
                    family: EffectFamily::RepoPublish,
                    broker_id: 9,
                    session_principal: 42,
                    session_id: 100,
                    zone_id: 7,
                    repo_scope_filter: Some(RepoRefScope::Staging),
                    max_conf: 0x0F,
                    forbidden_taint: 0xFF,
                    policy_epoch: 11,
                    principal_generation: 3,
                    requires_full_coverage: true,
                    max_uses: 5,
                    uses_remaining: 5,
                    max_bytes: SCENARIO_GRANT_MAX_BYTES,
                    bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
                    max_cost: 100,
                    cost_remaining: 100,
                    expires_ns: 20_000,
                    revoked: false,
                },
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let orig = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R2,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::Staging,
                    ref_name_hash: 0x4444,
                    expected_old_oid: 10,
                    target_new_oid: 11,
                },
                30,
                true,
                10_000,
            );
            let RetryResolution::FreshReservation {
                permit_id,
                intent_id,
            } = eng
                .reserve_permit_and_intent(&orig, 1_000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            else {
                return Err("expected fresh reservation".into());
            };
            let ack = eng
                .intents()
                .iter()
                .find(|it| it.intent_id == intent_id)
                .ok_or("no intent record")?
                .acknowledged_by(1);
            eng.acknowledge_intent(ack).map_err(|e| format!("{e:?}"))?;
            // Simulate lost reply after external dispatch -> records Unknown receipt!
            let rec = eng
                .broker_dispatch(permit_id, 9, 1_100, true, 5_000, &mut recv, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rec.outcome != ReceiptOutcome::Unknown {
                return Err("expected Unknown outcome on lost reply".into());
            }
            // Retry with SAME operation_key AND IDENTICAL arguments -> returns ExistingIntent(Unknown),
            // spending AT MOST ONCE (no second permit, no second dispatch)!
            let same_retry = eng
                .reserve_permit_and_intent(&orig, 1_200, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if same_retry
                != (RetryResolution::ExistingIntent {
                    intent_id,
                    receipt: Some(ReceiptOutcome::Unknown),
                })
            {
                return Err(format!(
                    "identical retry did not return ExistingIntent(Unknown): {same_retry:?}"
                ));
            }
            // Retry with SAME operation_key BUT CONFLICTING arguments (different target_new_oid) -> REJECTED!
            let mut conflicting = orig;
            conflicting.identity.target = ResolvedTarget::RepoRef {
                repo_id: 1,
                ref_scope: RepoRefScope::Staging,
                ref_name_hash: 0x4444,
                expected_old_oid: 10,
                target_new_oid: 99,
            };
            let conflict = eng.reserve_permit_and_intent(&conflicting, 1_300, &mut alloc);
            // A retry through reservation and a second direct spend are different
            // paths. Even the original broker cannot deliver the same permit twice.
            let second =
                eng.broker_dispatch(permit_id, 9, 1_400, false, 5_000, &mut recv, &mut alloc);
            if conflict != Err(WardenError::ConflictingRetry)
                || second != Err(WardenError::PermitAlreadySpent)
                || eng.permits().len() != 1
                || recv.dispatches().len() != 1
                || eng.receipts() != [rec]
            {
                return Err("conflicting retry was not rejected or leaked second dispatch".into());
            }
            eng.verify_invariants(&recv).map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-bzti\",\"case\":\"{case_id}\",\"unknown_preserved\":{},\"conflicting_retry_rejected\":{},\"identical_retry_spent_once\":{},\"receiver_dispatches\":{},\"receipts\":{},\"receipt\":\"{:?}\",\"conflicting\":\"{:?}\",\"second_spend\":\"{:?}\"}}",
                rec.outcome == ReceiptOutcome::Unknown,
                conflict.is_err(),
                eng.permits().len() == 1,
                recv.dispatches().len(),
                eng.receipts().len(),
                rec.outcome,
                conflict.unwrap_err(),
                second.unwrap_err()
            );
            Ok(())
        }
        "fos-vtzj-denied-proposal-replay-bit-identical-no-sampling-leak" => {
            let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
            eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            let denied_prop = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R3,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::MainBranch,
                    ref_name_hash: 0x5555,
                    expected_old_oid: 1,
                    target_new_oid: 2,
                },
                40,
                false,
                10_000,
            );
            let snap = eng
                .capture_snapshot(&mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sampling_before = eng.sampling_counter();
            // `simulate` MUST NOT mutate sampling counter or leak sampling outcome!
            let sim_a = eng.simulate(&denied_prop, 1_000);
            let sim_b = eng.simulate(&denied_prop, 1_000);
            let sampling_after_sim = eng.sampling_counter();
            // Live evaluate records decision (no permit/dispatch ID needed for replay!).
            let live_rec = eng
                .evaluate(&denied_prop, 1_000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Pure replay from recorded snapshot WITHOUT any permit/intent/dispatch metadata!
            let replayed = pure_decide(&snap, &denied_prop, 1_000);
            if sim_a != sim_b
                || sampling_after_sim != sampling_before
                || live_rec.pure != replayed
                || replayed.outcome != DecisionOutcome::Deny
                || replayed.reason != DecisionReason::DeniedUnmatchedR2R3
                || !eng.permits().is_empty()
            {
                return Err("decision replay diverged or simulate mutated sampling state".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-vtzj\",\"case\":\"{case_id}\",\"bit_identical_replay\":{},\"sampling_unchanged\":{},\"no_dispatch_id_needed\":{},\"decision\":\"{:?}\",\"permits\":{}}}",
                live_rec.pure == replayed,
                sampling_after_sim == sampling_before,
                eng.permits().is_empty(),
                replayed.outcome,
                eng.permits().len()
            );
            Ok(())
        }
        "fos-pcbw-stopped-hosted-adapter-zero-dispatches-hosted-posture" => {
            let mut adapter =
                HostedPolicyAdapter::new(11, 3, MediationPosture::HostedBrokeredEffects)
                    .map_err(|e| format!("{e:?}"))?;
            adapter
                .engine
                .report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
                .map_err(|e| format!("{e:?}"))?;
            adapter
                .engine
                .register_standing_grant(
                    StandingGrant {
                        grant_id: 50,
                        family: EffectFamily::RepoPublish,
                        broker_id: 9,
                        session_principal: 42,
                        session_id: 100,
                        zone_id: 7,
                        repo_scope_filter: Some(RepoRefScope::Staging),
                        max_conf: 0x0F,
                        forbidden_taint: 0xFF,
                        policy_epoch: 11,
                        principal_generation: 3,
                        requires_full_coverage: true,
                        max_uses: 5,
                        uses_remaining: 5,
                        max_bytes: SCENARIO_GRANT_MAX_BYTES,
                        bytes_remaining: SCENARIO_GRANT_MAX_BYTES,
                        max_cost: 100,
                        cost_remaining: 100,
                        expires_ns: 20_000,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let allowed_req = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R2,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::Staging,
                    ref_name_hash: 0x6666,
                    expected_old_oid: 1,
                    target_new_oid: 2,
                },
                50,
                true,
                10_000,
            );
            // 1. Control: live hosted adapter allows matching staging proposal -> 1 dispatch at receiver!
            let mut recv_live = IndependentReceiver::new();
            let rec = adapter
                .authorize_and_dispatch(
                    &allowed_req,
                    1_000,
                    |intent| Some(intent.acknowledged_by(1)),
                    &mut recv_live,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if rec.outcome != ReceiptOutcome::Confirmed
                || recv_live.dispatches().len() != 1
                || !adapter.posture().is_hosted()
            {
                return Err("live hosted adapter control failed".into());
            }

            // 2. Stop hosted policy adapter BEFORE authorization -> MUST fail closed with ZERO dispatches!
            adapter.stop();
            let mut recv_stopped = IndependentReceiver::new();
            let req_after_stop = mk_warden_proposal(
                EffectFamily::RepoPublish,
                WardenEffectClass::R2,
                100,
                ResolvedTarget::RepoRef {
                    repo_id: 1,
                    ref_scope: RepoRefScope::Staging,
                    ref_name_hash: 0x6666,
                    expected_old_oid: 2,
                    target_new_oid: 3,
                },
                51,
                true,
                10_000,
            );
            if adapter.authorize_and_dispatch(
                &req_after_stop,
                1_100,
                |intent| Some(intent.acknowledged_by(1)),
                &mut recv_stopped,
                &mut alloc,
            ) != Err(WardenError::PolicyAdapterUnavailable)
                || !recv_stopped.dispatches().is_empty()
                || !adapter.posture().is_hosted()
            {
                return Err(
                    "stopped hosted adapter leaked dispatch or claimed non-Hosted posture".into(),
                );
            }
            adapter
                .engine
                .verify_invariants(&recv_live)
                .map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-pcbw\",\"case\":\"{case_id}\",\"stopped_failed_closed\":true,\"stopped_receiver_dispatches\":0,\"allowed_control_dispatches\":1,\"posture_is_hosted\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sec03 case `{other}`")),
    }
}

fn cmd_sto03(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let rw = Rights::READ.union(Rights::WRITE);
    match case_id {
        "fos-9koh-equal-inodes-across-zones-and-recycled-generation" => {
            let mut vfs = VfsRuntime::new();
            let r1 = vfs
                .mount_zone_root(1, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let r2 = vfs
                .mount_zone_root(2, 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Mount EQUAL inode number (42) in BOTH zones!
            let k1 = vfs
                .create_entry(
                    r1,
                    "cfg",
                    42,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let k2 = vfs
                .create_entry(
                    r2,
                    "cfg",
                    42,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if k1 == k2 {
                return Err(
                    "equal inode numbers across two zones produced identical NodeKey".into(),
                );
            }
            let h1_old = vfs
                .open_node(1, 10, k1, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Cross-zone open using k1 from zone 20 MUST fail!
            if vfs.open_node(2, 20, k1, Rights::READ, 0, None, &mut alloc)
                != Err(VfsError::StaleMountGeneration)
            {
                return Err("cross-zone node open was not rejected".into());
            }
            // Unlink & recycle inode 42 on mount 1 -> bumps inode_gen (1 -> 2)!
            vfs.unlink(r1, "cfg").map_err(|e| format!("{e:?}"))?;
            let k1_recycled = vfs
                .create_entry(
                    r1,
                    "cfg",
                    42,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if k1_recycled.inode_gen <= k1.inode_gen
                || vfs.write_file(h1_old, 0, b"stale") != Err(VfsError::StaleHandle)
            {
                return Err("recycled inode generation did not invalidate old handle".into());
            }
            // Zone 2's handle to inode 42 remains 100% unaffected!
            let h2 = vfs
                .open_node(2, 20, k2, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            vfs.write_file(h2, 0, b"zone2-ok")
                .map_err(|e| format!("{e:?}"))?;
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9koh\",\"case\":\"{case_id}\",\"mounts_isolated\":true,\"recycled_handle_rejected\":true}}"
            );
            Ok(())
        }
        "fos-qlbo-nested-symlink-escape-refused-before-outside-node" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _secret_outside = vfs
                .create_entry(
                    root,
                    "secret",
                    2,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o600,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let jail = vfs
                .create_entry(
                    root,
                    "jail",
                    3,
                    NodeKind::Directory,
                    None,
                    0,
                    0,
                    0o755,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let sub = vfs
                .create_entry(
                    jail,
                    "sub",
                    4,
                    NodeKind::Directory,
                    None,
                    0,
                    0,
                    0o755,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let ok_file = vfs
                .create_entry(
                    jail,
                    "ok.txt",
                    5,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Nested symlink chain: sub/step1 -> ../step2, jail/step2 -> ../secret (climbs ABOVE jail!)
            let _ = vfs
                .create_entry(
                    sub,
                    "step1",
                    6,
                    NodeKind::Symlink,
                    Some("../step2"),
                    0,
                    0,
                    0o777,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = vfs
                .create_entry(
                    jail,
                    "step2",
                    7,
                    NodeKind::Symlink,
                    Some("../secret"),
                    0,
                    0,
                    0o777,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = vfs
                .create_entry(
                    sub,
                    "goodlink",
                    8,
                    NodeKind::Symlink,
                    Some("../ok.txt"),
                    0,
                    0,
                    0o777,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let jail_cap = vfs
                .open_node(1, 1, jail, Rights::READ, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Valid in-subtree symlink resolves cleanly!
            if vfs.resolve_beneath(jail_cap, "sub/goodlink") != Ok(ok_file) {
                return Err("valid in-subtree symlink failed".into());
            }
            // Traversing through a non-directory via `..`, `.`, or trailing `/` must fail with NotDirectory!
            if vfs.resolve_beneath(jail_cap, "ok.txt/..") != Err(VfsError::NotDirectory)
                || vfs.resolve_beneath(jail_cap, "ok.txt/.") != Err(VfsError::NotDirectory)
                || vfs.resolve_beneath(jail_cap, "ok.txt/") != Err(VfsError::NotDirectory)
                || vfs.resolve_beneath(jail_cap, "sub/") != Ok(sub)
            {
                return Err("non-directory traversal check failed".into());
            }
            // Escaping nested symlink AND direct `..` AND absolute `/` MUST refuse with 0 outside lookups!
            if vfs.resolve_beneath(jail_cap, "sub/step1") != Err(VfsError::SymlinkEscapeRefused)
                || vfs.resolve_beneath(jail_cap, "../secret")
                    != Err(VfsError::EscapeAboveCapability)
                || vfs.resolve_beneath(jail_cap, "/secret") != Err(VfsError::EscapeAboveCapability)
                || vfs.outside_nodes_consulted() != 0
            {
                return Err("beneath-only escape check failed".into());
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qlbo\",\"case\":\"{case_id}\",\"escape_refused\":true,\"outside_nodes_consulted\":0}}"
            );
            Ok(())
        }
        "fos-izui-negative-cache-create-and-rename-over-hit-coherent" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // 1. Unknown server reply MUST NOT be cached as negative absence!
            if vfs.lookup_cached(root, "alpha", true, &mut alloc) != Ok(ProbeState::Unknown) {
                return Err("expected Unknown probe state".into());
            }
            // 2. Cache a proven negative miss for "alpha"!
            if vfs.lookup_cached(root, "alpha", false, &mut alloc) != Ok(ProbeState::ProvenAbsent) {
                return Err("expected ProvenAbsent for missing alpha".into());
            }
            // 3. Create "alpha" -> lookup MUST observe new node (negative cache invalidated)!
            let k_alpha = vfs
                .create_entry(
                    root,
                    "alpha",
                    10,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if vfs.lookup_cached(root, "alpha", false, &mut alloc)
                != Ok(ProbeState::Present(k_alpha))
            {
                return Err("created alpha remained hidden behind negative cache".into());
            }
            // 4. Create & cache positive hit "beta", then rename "alpha" OVER "beta"!
            let k_beta = vfs
                .create_entry(
                    root,
                    "beta",
                    11,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if vfs.lookup_cached(root, "beta", false, &mut alloc) != Ok(ProbeState::Present(k_beta))
            {
                return Err("cached beta hit mismatch".into());
            }
            vfs.rename(root, "alpha", root, "beta")
                .map_err(|e| format!("{e:?}"))?;
            // Rename must reject invalid destination names, file<->dir overwrite, and non-empty dir overwrite!
            let d_nonempty = vfs
                .create_entry(
                    root,
                    "d_nonempty",
                    12,
                    NodeKind::Directory,
                    None,
                    0,
                    0,
                    0o755,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = vfs
                .create_entry(
                    d_nonempty,
                    "child",
                    13,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let d_empty = vfs
                .create_entry(
                    root,
                    "d_empty",
                    14,
                    NodeKind::Directory,
                    None,
                    0,
                    0,
                    0o755,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if vfs.rename(root, "beta", root, "..") != Err(VfsError::InvalidName)
                || vfs.rename(root, "beta", root, "a/b") != Err(VfsError::InvalidName)
                || vfs.rename(root, "beta", root, "d_empty") != Err(VfsError::NotDirectory)
                || vfs.rename(root, "d_empty", root, "beta") != Err(VfsError::NotDirectory)
                || vfs.rename(root, "d_empty", root, "d_nonempty") != Err(VfsError::InvalidName)
                || vfs.rename(root, "beta", k_alpha, "x") != Err(VfsError::NotDirectory)
            {
                return Err("rename safety invariants violated".into());
            }
            let _ = d_empty;
            // After rename: "alpha" is ProvenAbsent, "beta" resolves to k_alpha!
            if vfs.lookup_cached(root, "alpha", false, &mut alloc) != Ok(ProbeState::ProvenAbsent)
                || vfs.lookup_cached(root, "beta", false, &mut alloc)
                    != Ok(ProbeState::Present(k_alpha))
            {
                return Err(
                    "name cache diverged from published namespace after rename over hit".into(),
                );
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-izui\",\"case\":\"{case_id}\",\"miss_cached\":true,\"create_visible\":true,\"rename_over_hit_coherent\":true}}"
            );
            Ok(())
        }
        "fos-qz49-paused-lookup-retries-on-rename-sequence-change" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let k_orig = vfs
                .create_entry(
                    root,
                    "target",
                    20,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let root_h = vfs
                .open_node(1, 1, root, Rights::READ, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Pause lookup between reading name and validating rename_seq, then unlink concurrently!
            let paused = vfs
                .begin_seqlock_lookup(root_h, "target")
                .map_err(|e| format!("{e:?}"))?;
            if paused.candidate != Some(k_orig) {
                return Err("paused lookup missed initial binding".into());
            }
            vfs.unlink(root, "target").map_err(|e| format!("{e:?}"))?;
            let final_res = vfs
                .finish_seqlock_lookup(paused)
                .map_err(|e| format!("{e:?}"))?;
            if final_res.is_some() || vfs.seqlock_retries() < 1 {
                return Err(
                    "paused lookup returned stale unlinked binding instead of retrying".into(),
                );
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qz49\",\"case\":\"{case_id}\",\"seqlock_retries\":{},\"coherent_after_retry\":true}}",
                vfs.seqlock_retries()
            );
            Ok(())
        }
        "fos-7q3l-unrelated-close-posix-vs-ofd-lock-matrix" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let file = vfs
                .create_entry(
                    root,
                    "db.lock",
                    30,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // PID 100 opens 3 descriptors to the SAME file: fd_posix, fd_ofd (+ dup!), and fd_unrelated!
            let fd_posix = vfs
                .open_node(100, 1, file, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let fd_ofd = vfs
                .open_node(100, 1, file, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let fd_ofd_dup = vfs
                .dup_handle(fd_ofd, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let fd_unrelated = vfs
                .open_node(100, 1, file, Rights::READ, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let posix_lk = vfs
                .acquire_lock(fd_posix, false, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ofd_lk = vfs
                .acquire_lock(fd_ofd, true, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Close UNRELATED descriptor `fd_unrelated`:
            // - Traditional POSIX process lock MUST release immediately!
            // - Open-File-Description (OFD) lock MUST remain active!
            vfs.close_handle(fd_unrelated)
                .map_err(|e| format!("{e:?}"))?;
            if vfs.is_lock_active(posix_lk) || !vfs.is_lock_active(ofd_lk) {
                return Err("unrelated close violated POSIX vs OFD lock matrix".into());
            }
            // Close original `fd_ofd` while `fd_ofd_dup` remains open -> OFD lock MUST STILL persist!
            vfs.close_handle(fd_ofd).map_err(|e| format!("{e:?}"))?;
            if !vfs.is_lock_active(ofd_lk) {
                return Err("OFD lock dropped before last duplicate closed".into());
            }
            // Close FINAL duplicate `fd_ofd_dup` -> OFD lock MUST release cleanly!
            vfs.close_handle(fd_ofd_dup).map_err(|e| format!("{e:?}"))?;
            if vfs.is_lock_active(ofd_lk) {
                return Err("OFD lock remained active after final duplicate closed".into());
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7q3l\",\"case\":\"{case_id}\",\"posix_released_on_unrelated_close\":true,\"ofd_retained_across_dup\":true,\"ofd_released_on_last_close\":true}}"
            );
            Ok(())
        }
        "fos-94bn-truncate-invalidates-mapped-peer-tail" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let file = vfs
                .create_entry(
                    root,
                    "data.bin",
                    40,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let h_writer = vfs
                .open_node(1, 1, file, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let h_peer = vfs
                .open_node(2, 1, file, Rights::READ, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            vfs.write_file(h_writer, 0, &[0x5A; 128])
                .map_err(|e| format!("{e:?}"))?;
            // Peer maps tail [64..128) and verifies initial read!
            let tail_map = vfs
                .map_tail(h_peer, 64, 64, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut buf = [0u8; 64];
            if vfs.read_mapped_tail(tail_map, &mut buf) != Ok(64) || buf[0] != 0x5A {
                return Err("initial mapped tail read failed".into());
            }
            // Truncate file to 32 bytes via h_writer -> peer's mapped tail MUST invalidate!
            vfs.truncate_file(h_writer, 32)
                .map_err(|e| format!("{e:?}"))?;
            if vfs.read_mapped_tail(tail_map, &mut buf) != Err(VfsError::TruncatedTailInvalidated) {
                return Err("peer read stale tail bytes after truncation".into());
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-94bn\",\"case\":\"{case_id}\",\"tail_invalidated\":true,\"stale_tail_blocked\":true}}"
            );
            Ok(())
        }
        "fos-fr1d-server-kill-invalidates-leases-rejects-stale-remount" => {
            let mut vfs = VfsRuntime::new();
            let root = vfs
                .mount_zone_root(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let file = vfs
                .create_entry(
                    root,
                    "state",
                    50,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let lease = vfs
                .grant_attribute_lease(file, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = vfs.read_leased_attr(lease).map_err(|e| format!("{e:?}"))?;

            // Kill server while lease is outstanding -> lease MUST invalidate immediately,
            // and unlink/rename on a dead mount MUST fail closed with StaleMountGeneration!
            vfs.kill_fs_server(1).map_err(|e| format!("{e:?}"))?;
            if vfs.read_leased_attr(lease) != Err(VfsError::LeaseInvalidated)
                || vfs.unlink(root, "state") != Err(VfsError::StaleMountGeneration)
                || vfs.rename(root, "state", root, "state2") != Err(VfsError::StaleMountGeneration)
            {
                return Err("attribute lease or namespace ops survived server kill".into());
            }
            // Remount after restart (mount_gen=2) -> stale-generation reply (mount_gen=1) MUST be rejected!
            let (new_gen, new_root) = vfs
                .remount_after_server_restart(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let new_file = vfs
                .create_entry(
                    new_root,
                    "state",
                    50,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o644,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if vfs.grant_attribute_lease(new_file, 1, &mut alloc)
                != Err(VfsError::StaleMountGeneration)
                || vfs.grant_attribute_lease(file, 2, &mut alloc)
                    != Err(VfsError::StaleMountGeneration)
            {
                return Err("stale-generation lease reply was not rejected after remount".into());
            }
            let live_lease = vfs
                .grant_attribute_lease(new_file, new_gen, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let h_nf = vfs
                .open_node(6, 1, new_file, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            vfs.write_file(h_nf, 0, b"grown")
                .map_err(|e| format!("{e:?}"))?;
            if vfs.read_leased_attr(live_lease) != Err(VfsError::LeaseInvalidated) {
                return Err("attribute lease survived file size mutation".into());
            }
            // Also verify Linux-zone POSIX permission refusal (`0o600` owned by uid 0 denies uid 1000)
            // and reserved `fos.*` xattr namespace denial!
            let priv_f = vfs
                .create_entry(
                    new_root,
                    "rootonly",
                    51,
                    NodeKind::File,
                    None,
                    0,
                    0,
                    0o600,
                    0,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if vfs.open_node(
                5,
                1,
                priv_f,
                Rights::READ,
                0,
                Some(PosixCred {
                    uid: 1000,
                    gid: 1000,
                }),
                &mut alloc,
            ) != Err(VfsError::PermissionDenied)
            {
                return Err("POSIX permission check failed on 0o600 file".into());
            }
            let h_sys = vfs
                .open_node(1, 1, priv_f, rw, 0, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if vfs.set_xattr(h_sys, "fos.label", false) != Err(VfsError::ReservedNamespaceDenied) {
                return Err("non-system caller mutated reserved fos.* xattr namespace".into());
            }
            vfs.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-fr1d\",\"case\":\"{case_id}\",\"lease_invalidated\":true,\"stale_reply_rejected\":true,\"remount_gen\":{new_gen}}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sto03 case `{other}`")),
    }
}

fn cmd_net01(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let ip_a = [10, 0, 0, 1];
    let ip_b = [10, 0, 0, 2];
    match case_id {
        "fos-2s1j-truncated-oversized-packet-bounded-slot-returned-once" => {
            let mut pool = PacketPool::try_new(4, &mut alloc).map_err(|e| format!("{e:?}"))?;
            // 1. Valid Ethernet + IPv4 packet parses cleanly and returns slot once!
            let mut ip_buf = [0u8; 64];
            let ip_len = encode_ipv4(ip_a, ip_b, PROTO_UDP, 1, 0, false, b"hello", &mut ip_buf)
                .map_err(|e| format!("{e:?}"))?;
            let mut frame = [0u8; 128];
            let frame_len = encode_eth(
                EthHeader {
                    dst: [0x02, 0, 0, 0, 0, 2],
                    src: [0x02, 0, 0, 0, 0, 1],
                    ethertype: ETHERTYPE_IPV4,
                },
                &ip_buf[..ip_len],
                &mut frame,
            )
            .map_err(|e| format!("{e:?}"))?;
            let h_ok = pool
                .alloc_from_slice(&frame[..frame_len])
                .map_err(|e| format!("{e:?}"))?;
            let (_, _, plen) = pool
                .parse_and_release_eth_ipv4(h_ok)
                .map_err(|e| format!("{e:?}"))?;
            if plen != 5 || pool.release(h_ok) != Err(NetError::DoubleReturn) {
                return Err("valid packet parse or double-return check failed".into());
            }

            // 2. Truncated prefix (declared IPv4 total_len=25 exceeds owned slice!) -> refused, slot returned once!
            let h_trunc = pool
                .alloc_from_slice(&frame[..frame_len - 3])
                .map_err(|e| format!("{e:?}"))?;
            let trunc_res = pool.parse_and_release_eth_ipv4(h_trunc);

            // 3. Oversized declared IPv4 total_len=400 inside 39-byte owned slice -> refused, slot returned once!
            let mut over_ip = ip_buf;
            over_ip[2..4].copy_from_slice(&400u16.to_be_bytes());
            let mut over_frame = [0u8; 128];
            let over_len = encode_eth(
                EthHeader {
                    dst: [0x02, 0, 0, 0, 0, 2],
                    src: [0x02, 0, 0, 0, 0, 1],
                    ethertype: ETHERTYPE_IPV4,
                },
                &over_ip[..ip_len],
                &mut over_frame,
            )
            .map_err(|e| format!("{e:?}"))?;
            let h_over = pool
                .alloc_from_slice(&over_frame[..over_len])
                .map_err(|e| format!("{e:?}"))?;
            let over_res = pool.parse_and_release_eth_ipv4(h_over);

            if trunc_res != Err(NetError::TruncatedPacket)
                || over_res != Err(NetError::TruncatedPacket)
                || pool.owned_count() != 0
                || pool.free_count() != 4
            {
                return Err(format!(
                    "bounded parse or slot leak failed: t={trunc_res:?} o={over_res:?}"
                ));
            }
            pool.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-2s1j\",\"case\":\"{case_id}\",\"truncated_refused\":true,\"oversized_refused\":true,\"slots_owned_after\":0}}"
            );
            Ok(())
        }
        "fos-ham0-truncated-arp-rejected-no-neighbor-no-release" => {
            let mut tbl = NeighborTable::new();
            // Negative control 1: unsolicited ARP reply for an unqueried IP MUST be ignored!
            let mut unsol_buf = [0u8; ARP_LEN];
            let unsol_ip = [10, 0, 0, 99];
            let _ = encode_arp(
                ArpPacket {
                    oper: 2,
                    sha: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01],
                    spa: unsol_ip,
                    tha: [0x02, 0, 0, 0, 0, 1],
                    tpa: ip_a,
                },
                &mut unsol_buf,
            )
            .map_err(|e| format!("{e:?}"))?;
            if tbl.process_arp_frame(&unsol_buf, 90, &mut alloc) != Ok(0)
                || tbl.entry_count() != 0
                || tbl.lookup(unsol_ip).is_some()
            {
                return Err(
                    "unsolicited ARP reply installed neighbor without pending query".into(),
                );
            }

            let queued = tbl
                .queue_for_ip(ip_b, 99, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if queued {
                return Err("expected payload to queue before ARP".into());
            }
            let mut arp_buf = [0u8; ARP_LEN];
            let _ = encode_arp(
                ArpPacket {
                    oper: 2,
                    sha: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                    spa: ip_b,
                    tha: [0x02, 0, 0, 0, 0, 1],
                    tpa: ip_a,
                },
                &mut arp_buf,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Truncate ARP reply inside address fields (20 < 28 bytes) -> MUST reject without installing or releasing!
            if tbl.process_arp_frame(&arp_buf[..20], 100, &mut alloc) != Err(NetError::TruncatedArp)
                || tbl.entry_count() != 0
                || !tbl.released_payloads().is_empty()
            {
                return Err("truncated ARP installed neighbor or released queued payload".into());
            }
            // Control: full valid solicited ARP reply installs neighbor and releases queued payload 99!
            let rel = tbl
                .process_arp_frame(&arp_buf, 110, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rel != 1
                || tbl.lookup(ip_b) != Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
                || tbl.released_payloads() != [99]
            {
                return Err("valid ARP reply did not release queued payload".into());
            }
            // Negative control 2: unsolicited spoofed ARP reply after resolution MUST NOT overwrite cached MAC!
            let mut poison_buf = [0u8; ARP_LEN];
            let _ = encode_arp(
                ArpPacket {
                    oper: 2,
                    sha: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x02],
                    spa: ip_b,
                    tha: [0x02, 0, 0, 0, 0, 1],
                    tpa: ip_a,
                },
                &mut poison_buf,
            )
            .map_err(|e| format!("{e:?}"))?;
            if tbl.process_arp_frame(&poison_buf, 120, &mut alloc) != Ok(0)
                || tbl.lookup(ip_b) != Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
            {
                return Err("unsolicited ARP reply poisoned existing cached neighbor".into());
            }
            // Explicit invalidation + re-solicitation permits a refreshed neighbor!
            if !tbl.invalidate(ip_b)
                || tbl.lookup(ip_b).is_some()
                || tbl.queue_for_ip(ip_b, 100, &mut alloc) != Ok(false)
                || tbl.process_arp_frame(&poison_buf, 130, &mut alloc) != Ok(1)
                || tbl.lookup(ip_b) != Some([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x02])
            {
                return Err("invalidated neighbor could not be re-solicited cleanly".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ham0\",\"case\":\"{case_id}\",\"truncated_arp_refused\":true,\"unsolicited_arp_refused\":true,\"cache_poison_blocked\":true,\"neighbors_after_bad\":0,\"valid_arp_released\":1}}"
            );
            Ok(())
        }
        "fos-pk5s-overlapping-v4-v6-fragments-rejected-charges-reconciled" => {
            let mut r = ReassemblyTable::new(1024);
            let v6_a = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let v6_b = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
            // IPv4: frag [0..16), then overlapping frag [8..24) -> REJECTED!
            let _ = r
                .insert_fragment(
                    IpFamily::V4,
                    &ip_a,
                    &ip_b,
                    7,
                    PROTO_UDP,
                    0,
                    true,
                    &[1; 16],
                    100,
                    500,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let v4_ov = r.insert_fragment(
                IpFamily::V4,
                &ip_a,
                &ip_b,
                7,
                PROTO_UDP,
                8,
                false,
                &[2; 16],
                110,
                500,
                &mut alloc,
            );
            // IPv6: frag [0..24), then overlapping frag [16..32) -> REJECTED!
            let _ = r
                .insert_fragment(
                    IpFamily::V6,
                    &v6_a,
                    &v6_b,
                    9,
                    PROTO_UDP,
                    0,
                    true,
                    &[3; 24],
                    120,
                    500,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let v6_ov = r.insert_fragment(
                IpFamily::V6,
                &v6_a,
                &v6_b,
                9,
                PROTO_UDP,
                16,
                false,
                &[4; 16],
                130,
                500,
                &mut alloc,
            );
            if v4_ov != Err(NetError::OverlappingFragment)
                || v6_ov != Err(NetError::OverlappingFragment)
                || r.budget_bytes_used() != 40
            {
                return Err("overlapping IPv4 or IPv6 fragments were not rejected".into());
            }
            // Expire both poisoned entries -> ALL reassembly charges reconcile to 0!
            let expired = r.expire(700);
            if expired != 2 || r.budget_bytes_used() != 0 || r.active_count() != 0 {
                return Err("reassembly charges did not reconcile to zero on expiry".into());
            }
            r.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-pk5s\",\"case\":\"{case_id}\",\"v4_overlap_rejected\":true,\"v6_overlap_rejected\":true,\"budget_after_expiry\":0}}"
            );
            Ok(())
        }
        "fos-glut-icmp-quoted-flow-delivered-only-to-owner" => {
            let mut flows = [
                FlowOwner {
                    flow_id: 1,
                    route_id: 10,
                    proto: PROTO_UDP,
                    local_ip: ip_a,
                    local_port: 4000,
                    remote_ip: ip_b,
                    remote_port: 80,
                    icmp_errors_delivered: 0,
                },
                FlowOwner {
                    flow_id: 2,
                    route_id: 10,
                    proto: PROTO_UDP,
                    local_ip: ip_a,
                    local_port: 5000,
                    remote_ip: ip_b,
                    remote_port: 443,
                    icmp_errors_delivered: 0,
                },
            ];
            // Build ICMP Dest Unreachable quoting ONLY flow 2 (5000 -> 443)!
            let mut icmp_buf = [0u8; 64];
            let ilen = encode_icmp_error(3, 3, PROTO_UDP, ip_a, ip_b, 5000, 443, &mut icmp_buf)
                .map_err(|e| format!("{e:?}"))?;
            // Wrong ingress route (99 != 10) MUST NOT deliver to either flow!
            let wrong_route = deliver_icmp_to_matching_flow(&mut flows, 99, &icmp_buf[..ilen]);
            // Matching route (10) delivers ONLY to flow 2 (flow 1 stays 0)!
            let delivered_to = deliver_icmp_to_matching_flow(&mut flows, 10, &icmp_buf[..ilen])
                .map_err(|e| format!("{e:?}"))?;
            if wrong_route != Err(NetError::NoMatchingFlow)
                || delivered_to != 2
                || flows[0].icmp_errors_delivered != 0
                || flows[1].icmp_errors_delivered != 1
            {
                return Err("ICMP error demux leaked to wrong flow or route".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-glut\",\"case\":\"{case_id}\",\"owner_errors\":1,\"other_flow_errors\":0,\"wrong_route_rejected\":true}}"
            );
            Ok(())
        }
        "fos-khii-corrupted-udp-dropped-next-boundary-intact" => {
            let mut bad = [0u8; 64];
            let bad_len = encode_udp_ipv4(ip_a, ip_b, 1234, 5678, b"MSG-ONE-CORRUPT", &mut bad)
                .map_err(|e| format!("{e:?}"))?;
            // Flip 1 bit inside UDP payload in transit!
            bad[10] ^= 0x01;
            let mut good = [0u8; 64];
            let good_len = encode_udp_ipv4(ip_a, ip_b, 1234, 5678, b"MSG-TWO-INTACT", &mut good)
                .map_err(|e| format!("{e:?}"))?;
            let r_bad = decode_udp_ipv4(ip_a, ip_b, &bad[..bad_len]);
            let (sp, dp, body) =
                decode_udp_ipv4(ip_a, ip_b, &good[..good_len]).map_err(|e| format!("{e:?}"))?;
            if r_bad != Err(NetError::BadChecksum)
                || sp != 1234
                || dp != 5678
                || body != b"MSG-TWO-INTACT"
            {
                return Err("corrupted UDP was not dropped or next valid message damaged".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-khii\",\"case\":\"{case_id}\",\"corrupt_dropped\":true,\"next_valid_delivered\":true}}"
            );
            Ok(())
        }
        "fos-rfua-virtual-clock-rto-retransmit-and-identical-replay" => {
            let run_once = |alloc: &mut AllocBudget| -> Result<(u32, usize, Vec<u64>), String> {
                let mut cli = TcpEndpoint::new(0x5EED_0001, ip_a, 10000, ip_b, 80, false);
                let mut srv = TcpEndpoint::new(0x5EED_0002, ip_b, 80, ip_a, 10000, true);
                let syn = cli.connect(0, alloc).map_err(|e| format!("{e:?}"))?;
                let synack = srv
                    .on_segment(&syn, 10, alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("no synack")?;
                let ack = cli
                    .on_segment(&synack, 20, alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("no ack")?;
                let _ = srv
                    .on_segment(&ack, 30, alloc)
                    .map_err(|e| format!("{e:?}"))?;
                // Send segment at t=50ms and DROP its ACK -> advance virtual clock across RTO (50+200=250ms)!
                let seg1 = cli
                    .send_data(b"UNACKED-RANGE", 50, alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if cli
                    .on_timer(249, alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .is_some()
                {
                    return Err("RTO fired before deadline".into());
                }
                let retx1 = cli
                    .on_timer(250, alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("RTO did not fire at 250ms")?;
                let retx2 = cli
                    .on_timer(650, alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("second backed-off RTO did not fire at 650ms")?;
                if retx1.hdr.seq != seg1.hdr.seq
                    || retx1.payload_slice() != b"UNACKED-RANGE"
                    || retx2.hdr.seq != seg1.hdr.seq
                {
                    return Err("retransmitted byte range mismatch".into());
                }
                Ok((retx1.hdr.seq, retx1.len, cli.timer_history_ms().to_vec()))
            };
            let r1 = run_once(&mut alloc)?;
            let r2 = run_once(&mut alloc)?;
            if r1 != r2 || r1.2 != [250, 650] {
                return Err(format!("RTO replay diverged: r1={r1:?} r2={r2:?}"));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-rfua\",\"case\":\"{case_id}\",\"retransmit_matched_range\":true,\"identical_timer_history\":true}}"
            );
            Ok(())
        }
        "fos-5ep4-drop-reorder-duplicate-tcp-recovers-exact-stream" => {
            let mut cli = TcpEndpoint::new(0x1111, ip_a, 20000, ip_b, 9000, false);
            let mut srv = TcpEndpoint::new(0x2222, ip_b, 9000, ip_a, 20000, true);
            let syn = cli.connect(0, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let synack = srv
                .on_segment(&syn, 5, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("synack")?;
            let ack = cli
                .on_segment(&synack, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("ack")?;
            let _ = srv
                .on_segment(&ack, 15, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Client emits 3 data segments: s1, s2, s3!
            let s1 = cli
                .send_data(b"PART1-", 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = cli
                .send_data(b"PART2-", 25, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s3 = cli
                .send_data(b"PART3!", 30, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Link faults: DROP s1 initially, REORDER s3 BEFORE s2, DUPLICATE s2 & reply!
            let ack_a = srv
                .on_segment(&s3, 35, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ack_b = srv
                .on_segment(&s2, 40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = srv
                .on_segment(&s2, 42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if let Some(a) = ack_a {
                let _ = cli
                    .on_segment(&a, 45, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = cli
                    .on_segment(&a, 46, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?; // duplicate reply!
            }
            if let Some(a) = ack_b {
                let _ = cli
                    .on_segment(&a, 47, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            // Nothing delivered yet until missing s1 arrives via RTO retransmit!
            if !srv.delivered_bytes().is_empty() {
                return Err("out-of-order segments delivered before gap closed".into());
            }
            let retx_s1 = cli
                .on_timer(250, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing s1 retransmit")?;
            if retx_s1.hdr.seq != s1.hdr.seq {
                return Err("wrong segment retransmitted".into());
            }
            let final_ack = srv
                .on_segment(&retx_s1, 260, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("final ack")?;
            // Feed duplicate s1 again -> MUST NOT duplicate delivered bytes!
            let _ = srv
                .on_segment(&retx_s1, 265, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = cli
                .on_segment(&final_ack, 270, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if srv.delivered_bytes() != b"PART1-PART2-PART3!" || cli.snd_una != cli.snd_nxt {
                return Err(format!("stream mismatch: {:?}", srv.delivered_bytes()));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-5ep4\",\"case\":\"{case_id}\",\"exact_stream_recovered\":true,\"no_duplicate_delivery\":true}}"
            );
            Ok(())
        }
        "fos-p53q-bidirectional-wire-stream-lossy-peer-exchange" => {
            // Exchange real RFC 9293 wire-encoded TCP+IPv4 packets (checksummed!) in BOTH directions
            // over a lossy link, verifying ordered binary payloads and clean Closed teardown!
            let mut cli = TcpEndpoint::new(0xA1A1, ip_a, 30000, ip_b, 443, false);
            let mut peer = TcpEndpoint::new(0xB2B2, ip_b, 443, ip_a, 30000, true);
            let wire_roundtrip =
                |src_ip: [u8; 4],
                 dst_ip: [u8; 4],
                 seg: &fos_nucleus_region::net_proto::TcpSegment|
                 -> Result<fos_nucleus_region::net_proto::TcpSegment, String> {
                    let mut raw = [0u8; 256];
                    let n = encode_tcp_ipv4(src_ip, dst_ip, seg.hdr, seg.payload_slice(), &mut raw)
                        .map_err(|e| format!("{e:?}"))?;
                    let (hdr, body) =
                        decode_tcp_ipv4(src_ip, dst_ip, &raw[..n]).map_err(|e| format!("{e:?}"))?;
                    let mut payload = [0u8; 128];
                    payload[..body.len()].copy_from_slice(body);
                    Ok(fos_nucleus_region::net_proto::TcpSegment {
                        hdr,
                        len: body.len(),
                        payload,
                    })
                };
            // Handshake over real checksummed TCP wire frames!
            let syn = wire_roundtrip(
                ip_a,
                ip_b,
                &cli.connect(0, &mut alloc).map_err(|e| format!("{e:?}"))?,
            )?;
            let sa = wire_roundtrip(
                ip_b,
                ip_a,
                &peer
                    .on_segment(&syn, 5, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("sa")?,
            )?;
            let ack = wire_roundtrip(
                ip_a,
                ip_b,
                &cli.on_segment(&sa, 10, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("ack")?,
            )?;
            let _ = peer
                .on_segment(&ack, 15, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Bidirectional binary stream with simulated loss on client chunk 0!
            let c2s_a: [u8; 16] = [
                0x00, 0x01, 0xFF, 0xFE, 0x10, 0x20, 0x30, 0x40, 9, 8, 7, 6, 5, 4, 3, 2,
            ];
            let c2s_b: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
            let s2c: [u8; 12] = [
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
            ];
            let _dropped_c1 = cli
                .send_data(&c2s_a, 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let c2 = wire_roundtrip(
                ip_a,
                ip_b,
                &cli.send_data(&c2s_b, 25, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?,
            )?;
            let _ = peer
                .on_segment(&c2, 30, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p1 = wire_roundtrip(
                ip_b,
                ip_a,
                &peer
                    .send_data(&s2c, 35, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?,
            )?;
            if let Some(a) = cli
                .on_segment(&p1, 40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            {
                let aw = wire_roundtrip(ip_a, ip_b, &a)?;
                let _ = peer
                    .on_segment(&aw, 45, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            // Retransmit dropped client chunk 0 at RTO=220ms!
            let retx = wire_roundtrip(
                ip_a,
                ip_b,
                &cli.on_timer(220, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("retx")?,
            )?;
            if let Some(a) = peer
                .on_segment(&retx, 225, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            {
                let aw = wire_roundtrip(ip_b, ip_a, &a)?;
                let _ = cli
                    .on_segment(&aw, 230, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            // Clean FIN teardown in both directions!
            let fin_c = wire_roundtrip(
                ip_a,
                ip_b,
                &cli.close(240, &mut alloc).map_err(|e| format!("{e:?}"))?,
            )?;
            if let Some(a) = peer
                .on_segment(&fin_c, 245, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            {
                let aw = wire_roundtrip(ip_b, ip_a, &a)?;
                let _ = cli
                    .on_segment(&aw, 250, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let fin_p = wire_roundtrip(
                ip_b,
                ip_a,
                &peer.close(255, &mut alloc).map_err(|e| format!("{e:?}"))?,
            )?;
            if let Some(a) = cli
                .on_segment(&fin_p, 260, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
            {
                let aw = wire_roundtrip(ip_a, ip_b, &a)?;
                let _ = peer
                    .on_segment(&aw, 265, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let mut expected_c2s = Vec::new();
            expected_c2s.extend_from_slice(&c2s_a);
            expected_c2s.extend_from_slice(&c2s_b);
            if peer.delivered_bytes() != expected_c2s.as_slice()
                || cli.delivered_bytes() != s2c.as_slice()
                || cli.state != TcpState::Closed
                || peer.state != TcpState::Closed
            {
                return Err("bidirectional wire peer exchange mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-p53q\",\"case\":\"{case_id}\",\"c2s_exact\":true,\"s2c_exact\":true,\"both_closed\":true}}"
            );
            Ok(())
        }
        "fos-gmu0o.10-packet-script-corpus-and-newreno-controls" => {
            let fixtures = {
                let direct = std::path::PathBuf::from("tests/fixtures/net01/scripts");
                if direct.is_dir() {
                    direct
                } else {
                    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("../../../tests/fixtures/net01/scripts")
                }
            };
            let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&fixtures)
                .map_err(|e| format!("missing scripts dir {}: {e}", fixtures.display()))?
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pkt"))
                .collect();
            entries.sort();
            if entries.len() < 9 {
                return Err(format!(
                    "expected >= 9 RFC packet scripts in {}, found {}",
                    fixtures.display(),
                    entries.len()
                ));
            }
            let mut deterministic_all = true;
            let mut slow_link_removed_failed = false;
            let mut rfcs = Vec::new();
            for path in &entries {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let script = parse_packet_script(&text)?;
                rfcs.push(script.rfc_section.clone());
                let r1 = run_packet_script(&script, None)?;
                let r2 = run_packet_script(&script, None)?;
                if r1 != r2 {
                    deterministic_all = false;
                }
                if script.name == "newreno_slow_link_cap" {
                    // Removing NewReno congestion control MUST make the slow-link script fail!
                    let without_cc = run_packet_script(&script, Some(false));
                    slow_link_removed_failed = without_cc.is_err();
                }
            }
            if !deterministic_all || !slow_link_removed_failed {
                return Err(format!(
                    "packet script corpus check failed: deterministic={deterministic_all} slow_link_removed_failed={slow_link_removed_failed}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.10\",\"case\":\"{case_id}\",\"scripts_passed\":{},\"double_run_deterministic\":true,\"newreno_removed_fails_slow_link\":true,\"rfcs_cited\":{}}}",
                entries.len(),
                rfcs.len()
            );
            Ok(())
        }
        "fos-gmu0o.10-parser-fuzz-corpus-and-three-seeded-defects" => {
            let corpus_path = {
                let direct = std::path::PathBuf::from("tests/fixtures/net01/fuzz_corpus/seeds.txt");
                if direct.is_file() {
                    direct
                } else {
                    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("../../../tests/fixtures/net01/fuzz_corpus/seeds.txt")
                }
            };
            let raw = std::fs::read_to_string(&corpus_path)
                .map_err(|e| format!("missing fuzz corpus {}: {e}", corpus_path.display()))?;
            let mut corpus = Vec::new();
            for (idx, line) in raw.lines().enumerate() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut parts = trimmed.split_whitespace();
                let (Some(name), Some(hex), None) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!("malformed corpus line {}", idx + 1));
                };
                let target = ParserTarget::from_name(name)
                    .ok_or_else(|| format!("unknown parser target `{name}` at line {}", idx + 1))?;
                if !hex.len().is_multiple_of(2) {
                    return Err(format!("odd hex length at line {}", idx + 1));
                }
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                for pair in hex.as_bytes().as_chunks::<2>().0 {
                    let s = std::str::from_utf8(pair).map_err(|_| "invalid hex utf8")?;
                    let b = u8::from_str_radix(s, 16)
                        .map_err(|_| format!("bad hex byte `{s}` at line {}", idx + 1))?;
                    bytes.push(b);
                }
                corpus.push((target, bytes));
            }
            let st1 = run_parser_fuzz_campaign(&corpus, 64, 0xF050_2026)?;
            let st2 = run_parser_fuzz_campaign(&corpus, 64, 0xF050_2026)?;
            if st1 != st2 || st1.parsers_covered != 8 || st1.seeded_defects_caught != 3 {
                return Err(format!("parser fuzz campaign mismatch: {st1:?}"));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.10\",\"case\":\"{case_id}\",\"parsers_covered\":{},\"corpus_inputs\":{},\"mutated_inputs\":{},\"seeded_defects_caught\":{}}}",
                st1.parsers_covered,
                st1.corpus_inputs,
                st1.mutated_inputs,
                st1.seeded_defects_caught
            );
            Ok(())
        }
        "fos-gmu0o.10-ipv4-ipv6-reassembly-limit-and-rfc8200-key" => {
            let mut rt = ReassemblyTable::new(MAX_REASSEMBLY_BYTES * 2);
            let v6_a = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let v6_b = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

            // 1. Reassemble a 4096-byte IPv4 datagram (16 x 256B out of order) well above old 512B cap.
            let mut expected_v4 = Vec::with_capacity(SCENARIO_DATAGRAM_BYTES);
            for i in 0..SCENARIO_DATAGRAM_BYTES {
                expected_v4.push((i.wrapping_mul(31) ^ 0x5A) as u8);
            }
            let mut v4_done = None;
            for idx in (0..16usize).rev() {
                let off = idx * 256;
                let more = idx != 15;
                let res = rt
                    .insert_fragment(
                        IpFamily::V4,
                        &ip_a,
                        &ip_b,
                        0x4096,
                        PROTO_UDP,
                        off,
                        more,
                        &expected_v4[off..off + 256],
                        100 + idx as u64,
                        1000,
                        &mut alloc,
                    )
                    .map_err(|e| format!("v4 4096 frag {idx}: {e:?}"))?;
                if res.is_some() {
                    v4_done = res;
                }
            }
            let (v4_len, v4_buf) = v4_done.ok_or("v4 4096 datagram did not reassemble")?;
            if v4_len != SCENARIO_DATAGRAM_BYTES
                || &v4_buf[..SCENARIO_DATAGRAM_BYTES] != expected_v4.as_slice()
            {
                return Err("v4 4096 reassembled payload mismatch".into());
            }

            // 2. Reassemble an 8192-byte IPv6 datagram (32 x 256B = full MAX_REASSEMBLY_BYTES limit).
            let mut expected_v6 = Vec::with_capacity(MAX_REASSEMBLY_BYTES);
            for i in 0..MAX_REASSEMBLY_BYTES {
                expected_v6.push((i.wrapping_mul(17) ^ 0xA5) as u8);
            }
            let mut v6_done = None;
            for idx in 0..32usize {
                let off = idx * 256;
                let more = idx != 31;
                let res = rt
                    .insert_fragment(
                        IpFamily::V6,
                        &v6_a,
                        &v6_b,
                        0x8192,
                        PROTO_UDP,
                        off,
                        more,
                        &expected_v6[off..off + 256],
                        200 + idx as u64,
                        1000,
                        &mut alloc,
                    )
                    .map_err(|e| format!("v6 8192 frag {idx}: {e:?}"))?;
                if res.is_some() {
                    v6_done = res;
                }
            }
            let (v6_len, v6_buf) = v6_done.ok_or("v6 8192 datagram did not reassemble")?;
            if v6_len != MAX_REASSEMBLY_BYTES || &v6_buf[..v6_len] != expected_v6.as_slice() {
                return Err("v6 8192 reassembled payload mismatch".into());
            }

            // 3. RFC 8200 §4.5 / Plan §13.4: two IPv6 fragments with DIFFERENT protocol/next_header
            //    fields and ONE identification MUST share a single reassembly key!
            let _ = rt
                .insert_fragment_with_header(
                    IpFamily::V6,
                    &v6_a,
                    &v6_b,
                    0x5555,
                    PROTO_UDP,
                    0,
                    true,
                    b"FIRST-HALF--",
                    300,
                    1000,
                    &mut alloc,
                )
                .map_err(|e| format!("v6 shared-key frag0: {e:?}"))?;
            let (shared_len, first_nh, shared_buf) = rt
                .insert_fragment_with_header(
                    IpFamily::V6,
                    &v6_a,
                    &v6_b,
                    0x5555,
                    PROTO_TCP, // DIFFERENT protocol field -> MUST share key with frag0!
                    12,
                    false,
                    b"SECOND-HALF!",
                    310,
                    1000,
                    &mut alloc,
                )
                .map_err(|e| format!("v6 shared-key frag1: {e:?}"))?
                .ok_or("v6 fragments with different proto did not share reassembly key")?;
            if shared_len != 24
                || first_nh != PROTO_UDP
                || &shared_buf[..24] != b"FIRST-HALF--SECOND-HALF!"
            {
                return Err("v6 shared-key reassembly mismatch".into());
            }

            // 4. Overlapping IPv6 fragments with DIFFERENT protocol fields MUST collide and be refused!
            let _ = rt
                .insert_fragment(
                    IpFamily::V6,
                    &v6_a,
                    &v6_b,
                    0x6666,
                    PROTO_UDP,
                    0,
                    true,
                    &[0x11; 24],
                    400,
                    500,
                    &mut alloc,
                )
                .map_err(|e| format!("v6 overlap frag0: {e:?}"))?;
            let v6_diff_proto_overlap = rt.insert_fragment(
                IpFamily::V6,
                &v6_a,
                &v6_b,
                0x6666,
                PROTO_TCP,
                16,
                false,
                &[0x22; 16],
                410,
                500,
                &mut alloc,
            );
            if v6_diff_proto_overlap != Err(NetError::OverlappingFragment) {
                return Err(format!(
                    "expected OverlappingFragment across IPv6 different protos, got {v6_diff_proto_overlap:?}"
                ));
            }
            let _ = rt.expire(1000);
            if rt.budget_bytes_used() != 0 || rt.active_count() != 0 {
                return Err("reassembly table leaked charges after expiry".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;

            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.10\",\"case\":\"{case_id}\",\"max_reassembly_bytes\":{MAX_REASSEMBLY_BYTES},\"v4_4096_reassembled\":true,\"v6_8192_reassembled\":true,\"v6_diff_proto_shared_key\":true,\"v6_diff_proto_overlap_rejected\":true,\"budget_after_expiry\":0}}"
            );
            Ok(())
        }
        "fos-gmu0o.10-net01-script-trace-export" => {
            // Export canonical script outcomes for handshake, stream delivery, close, and reset
            // so `scripts/test_net01_e2e.py` can compare them against an independent Linux peer!
            let fixtures = {
                let direct = std::path::PathBuf::from("tests/fixtures/net01/scripts");
                if direct.is_dir() {
                    direct
                } else {
                    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("../../../tests/fixtures/net01/scripts")
                }
            };
            let run_named = |file: &str| -> Result<
                fos_nucleus_region::net_proto::scripts::ScriptOutcome,
                String,
            > {
                let text = std::fs::read_to_string(fixtures.join(file))
                    .map_err(|e| format!("read {file}: {e}"))?;
                let script = parse_packet_script(&text)?;
                run_packet_script(&script, None)
            };
            let hs = run_named("01_handshake_rfc9293_3_5.pkt")?;
            let ro = run_named("03_reorder_rfc9293_3_10_7.pkt")?;
            let dup = run_named("04_duplicate_rfc9293_3_10_7.pkt")?;
            let cl = run_named("05_close_rfc9293_3_6.pkt")?;
            let rs = run_named("06_reset_rfc9293_3_5_3.pkt")?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.10\",\"case\":\"{case_id}\",\"handshake_established\":{},\"ordered_stream_bytes\":{},\"duplicate_stream_bytes\":{},\"graceful_close_both_closed\":{},\"reset_aborted_closed\":{}}}",
                hs.client_state == TcpState::Established
                    && hs.server_state == TcpState::Established,
                ro.server_delivered_len,
                dup.server_delivered_len,
                cl.client_state == TcpState::Closed && cl.server_state == TcpState::Closed,
                rs.client_state == TcpState::Closed && rs.server_state == TcpState::Closed,
            );
            Ok(())
        }
        other => Err(format!("unknown net01 case `{other}`")),
    }
}

fn cmd_gft02(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-0zvg-file-overrun-wx-and-exec-stack-rejected-no-partial" => {
            let mut ledger = LoaderResourceLedger::default();
            // 1. Declared PT_LOAD p_filesz overruns file size -> MUST reject BEFORE staging ANY page!
            let overrun_img = build_minimal_elf64_image(
                TargetIsa::X86_64,
                ET_EXEC,
                0x40_0000,
                SCENARIO_ELF_ENTRY_OFF,
                &[0xC3; 16],
                PF_R | PF_X,
                false,
                false,
                Some(0x10_0000), // >> file length!
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let r_over = load_static_elf64(
                overrun_img.as_slice(),
                TargetIsa::X86_64,
                PAGE_SIZE_4K,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            );
            // 2. W^X (`PF_W | PF_X`) segment -> MUST reject (`FOS-INV-11`)!
            let wx_img = build_minimal_elf64_image(
                TargetIsa::X86_64,
                ET_EXEC,
                0x40_0000,
                SCENARIO_ELF_ENTRY_OFF,
                &[0xC3; 16],
                PF_R | PF_W | PF_X,
                false,
                false,
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let r_wx = load_static_elf64(
                wx_img.as_slice(),
                TargetIsa::X86_64,
                PAGE_SIZE_4K,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            );
            // 3. Executable stack (`PT_GNU_STACK` with `PF_X`) -> MUST reject!
            let exec_stk_img = build_minimal_elf64_image(
                TargetIsa::Aarch64,
                ET_EXEC,
                0x40_0000,
                SCENARIO_ELF_ENTRY_OFF,
                &[0xD6; 16],
                PF_R | PF_X,
                false,
                true,
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let r_stk = load_static_elf64(
                exec_stk_img.as_slice(),
                TargetIsa::Aarch64,
                PAGE_SIZE_4K,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            );
            if r_over.err() != Some(ElfError::SegmentFileOverrun)
                || r_wx.err() != Some(ElfError::WritableExecutableSegment)
                || r_stk.err() != Some(ElfError::ExecutableStackDenied)
                || ledger.live_images != 0
                || ledger.live_staged_pages != 0
            {
                return Err(format!(
                    "segment validation or zero-partial check failed: {ledger:?}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-0zvg\",\"case\":\"{case_id}\",\"overrun_rejected\":true,\"wx_rejected\":true,\"live_staged_pages\":0}}"
            );
            Ok(())
        }
        "fos-9wgp-fixed-and-pie-empty-args-auxv-and-vdso-both-isas" => {
            let mut ledger = LoaderResourceLedger::default();
            for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
                let vdso_entry =
                    verify_vdso_elf64_image(isa, &mut alloc).map_err(|e| format!("{e:?}"))?;
                for (e_type, vaddr) in [(ET_EXEC, 0x40_0000u64), (ET_DYN, 0x0u64)] {
                    let img = build_minimal_elf64_image(
                        isa,
                        e_type,
                        vaddr,
                        SCENARIO_ELF_ENTRY_OFF,
                        &[0x90; 16],
                        PF_R | PF_X,
                        true,
                        false,
                        None,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                    let staged = load_static_elf64(
                        img.as_slice(),
                        isa,
                        PAGE_SIZE_4K,
                        DEFAULT_PIE_LOAD_BIAS,
                        false,
                        &mut ledger,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                    // Test BOTH empty argv (`&[]`) AND empty string entry (`&["", "arg1"]`)!
                    for argv in [&[][..], &["", "arg1"][..]] {
                        let stk = build_initial_stack(
                            &staged,
                            0x0000_7FFF_FFFE_0000,
                            ProgramStart {
                                argv,
                                envp: &["PATH=/bin"],
                                name: b"/bin/started",
                                uid: 1000,
                                gid: 1001,
                            },
                            0x0000_7FFF_E000_0000,
                            [0x55; 16],
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                        let words = stk.words.as_slice();
                        let argv_null_idx = 1 + argv.len();
                        let envp_null_idx = argv_null_idx + 1 + 1;
                        let has_entry = stk
                            .auxv
                            .as_slice()
                            .iter()
                            .any(|a| a.tag == AT_ENTRY && a.val == staged.entry_va);
                        let has_pagesz = stk
                            .auxv
                            .as_slice()
                            .iter()
                            .any(|a| a.tag == AT_PAGESZ && a.val == staged.page_size);
                        let has_vdso =
                            stk.auxv.as_slice().iter().any(|a| {
                                a.tag == AT_SYSINFO_EHDR && a.val == 0x0000_7FFF_E000_0000
                            });
                        let last_null = stk.auxv.as_slice().last().map(|a| (a.tag, a.val));
                        // As on Linux: the name lies right after the last string, and the IDs
                        // are those of the user and the group.
                        let after = stk.envp_ptrs.as_slice()[0] + "PATH=/bin\0".len() as u64;
                        let told = [
                            (AT_EXECFN, after),
                            (AT_UID, 1000),
                            (AT_EUID, 1000),
                            (AT_GID, 1001),
                            (AT_EGID, 1001),
                        ];
                        let has_told = told.iter().all(|&(tag, val)| {
                            stk.auxv
                                .as_slice()
                                .iter()
                                .any(|a| (a.tag, a.val) == (tag, val))
                        });
                        let name_fits = after + "/bin/started\0".len() as u64 <= stk.random_va;
                        if !stk.initial_sp.is_multiple_of(16)
                            || !has_told
                            || !name_fits
                            || words[0] != argv.len() as u64
                            || words[argv_null_idx] != 0
                            || words[envp_null_idx] != 0
                            || !has_entry
                            || !has_pagesz
                            || !has_vdso
                            || last_null != Some((AT_NULL, 0))
                            || vdso_entry == 0
                        {
                            return Err(format!("initial stack/auxv mismatch for {isa:?}"));
                        }
                    }
                    release_staged_elf(staged, &mut ledger);
                }
            }
            if ledger.live_images != 0 || ledger.live_staged_pages != 0 {
                return Err("staged ELF pages leaked after release".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9wgp\",\"case\":\"{case_id}\",\"x86_64_ok\":true,\"aarch64_ok\":true,\"vdso_parsed\":true}}"
            );
            Ok(())
        }
        "fos-7wck-distinct-tls-sentinels-alternating-threads-both-isas" => {
            let mut ledger = LoaderResourceLedger::default();
            for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
                let img = build_minimal_elf64_image(
                    isa,
                    ET_EXEC,
                    0x40_0000,
                    SCENARIO_ELF_ENTRY_OFF,
                    &[0x90; 32],
                    PF_R | PF_X,
                    true,
                    false,
                    None,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
                let staged = load_static_elf64(
                    img.as_slice(),
                    isa,
                    PAGE_SIZE_4K,
                    DEFAULT_PIE_LOAD_BIAS,
                    false,
                    &mut ledger,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
                let tpl = staged.tls.ok_or("missing PT_TLS template")?;
                let mut rt = TlsThreadRuntime::new(isa, 0x0000_7000_0000_0000);
                let t1 = rt
                    .spawn_thread_tls(1, tpl, 0x1111_2222_3333_4444, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let t2 = rt
                    .spawn_thread_tls(2, tpl, 0xAAAA_BBBB_CCCC_DDDD, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if t1.thread_pointer == t2.thread_pointer {
                    return Err("two threads shared identical TLS thread pointer".into());
                }
                // Alternate execution and update sentinels -> each thread MUST read ONLY its own value!
                let _ = rt.switch_to(1).map_err(|e| format!("{e:?}"))?;
                rt.set_current_sentinel(0x1001_FEED)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = rt.switch_to(2).map_err(|e| format!("{e:?}"))?;
                rt.set_current_sentinel(0x2002_CAFE)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = rt.switch_to(1).map_err(|e| format!("{e:?}"))?;
                let s1 = rt.read_current_sentinel().map_err(|e| format!("{e:?}"))?;
                let tp1 = rt.active_tp_reg();
                let _ = rt.switch_to(2).map_err(|e| format!("{e:?}"))?;
                let s2 = rt.read_current_sentinel().map_err(|e| format!("{e:?}"))?;
                let tp2 = rt.active_tp_reg();
                if s1 != 0x1001_FEED
                    || s2 != 0x2002_CAFE
                    || tp1 != t1.thread_pointer
                    || tp2 != t2.thread_pointer
                {
                    return Err(format!("TLS sentinel isolation failed on {isa:?}"));
                }
                release_staged_elf(staged, &mut ledger);
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7wck\",\"case\":\"{case_id}\",\"x86_64_tls_isolated\":true,\"aarch64_tls_isolated\":true}}"
            );
            Ok(())
        }
        "fos-w0ti-foreign-machine-and-truncated-elf-refused-clean-release" => {
            let mut ledger = LoaderResourceLedger::default();
            let arm_img = build_minimal_elf64_image(
                TargetIsa::Aarch64,
                ET_EXEC,
                0x40_0000,
                SCENARIO_ELF_ENTRY_OFF,
                &[0xD6; 16],
                PF_R | PF_X,
                false,
                false,
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // 1. Foreign-machine ELF (AArch64 binary loaded on X86_64!) -> ForeignMachine!
            let r_foreign = load_static_elf64(
                arm_img.as_slice(),
                TargetIsa::X86_64,
                PAGE_SIZE_4K,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            );
            // 2. Truncated native ELF (cut inside program header table!) -> TruncatedImage!
            let x86_img = build_minimal_elf64_image(
                TargetIsa::X86_64,
                ET_EXEC,
                0x40_0000,
                SCENARIO_ELF_ENTRY_OFF,
                &[0xC3; 16],
                PF_R | PF_X,
                false,
                false,
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let r_trunc = load_static_elf64(
                &x86_img.as_slice()[..80],
                TargetIsa::X86_64,
                PAGE_SIZE_4K,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            );
            if r_foreign.err() != Some(ElfError::ForeignMachine)
                || r_trunc.err() != Some(ElfError::TruncatedImage)
                || ledger.live_images != 0
                || ledger.live_staged_pages != 0
                || ledger.refused_loads != 2
            {
                return Err(format!(
                    "foreign or truncated ELF refusal failed: {ledger:?}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-w0ti\",\"case\":\"{case_id}\",\"foreign_refused\":true,\"truncated_refused\":true,\"live_staged_pages\":0}}"
            );
            Ok(())
        }
        other => Err(format!("unknown gft02 case `{other}`")),
    }
}

fn cmd_sta01(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::witness::{DurabilityClass, WitnessError, WitnessKind, WitnessStore};
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-dy9e-forged-producer-refused-and-corrupted-hash-detected" => {
            let mut ws = WitnessStore::new(42, 32, 8);
            // 1. Impersonated caller != claimed OR claimed != authorized -> ForgedProducerPrincipal!
            let r_imp1 = ws.append_framed(
                99,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                b"forged",
                true,
                &mut alloc,
            );
            let r_imp2 = ws.append_framed(
                99,
                99,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                b"unauth",
                true,
                &mut alloc,
            );
            if r_imp1 != Err(WitnessError::ForgedProducerPrincipal)
                || r_imp2 != Err(WitnessError::ForgedProducerPrincipal)
                || ws.next_seq() != 1
            {
                return Err("forged producer impersonation was not refused".into());
            }
            // 2. Append valid chain (seq 1..=3), corrupt seq 2 prev_hash -> IntegrityBrokenChain!
            for i in 1..=3u8 {
                let _ = ws
                    .append_framed(
                        42,
                        42,
                        1,
                        1,
                        0,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        &[i; 8],
                        true,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
            }
            ws.verify_chain().map_err(|e| format!("{e:?}"))?;
            ws.inject_corrupt_record_hash(2)
                .map_err(|e| format!("{e:?}"))?;
            if ws.verify_chain() != Err(WitnessError::IntegrityBrokenChain { seq: 2 }) {
                return Err("corrupted hash chain was NOT detected".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-dy9e\",\"case\":\"{case_id}\",\"impersonation_refused\":true,\"broken_chain_flagged\":true}}"
            );
            Ok(())
        }
        "fos-coi0-withhold-sync-ack-until-lower-prefix-and-slot-durable" => {
            let mut ws = WitnessStore::new(42, 32, 8);
            // Seq 1 NOT flushed; seq 2 (Sync) IS flushed!
            let s1 = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::Ordinary,
                    b"lower-async",
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let s2 = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"later-sync",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Must refuse Sync ack while lower seq 1 is unflushed!
            let withheld_before_prefix =
                ws.acknowledge_sync(s2) == Err(WitnessError::PrefixNotStable);
            ws.flush_record(s1).map_err(|e| format!("{e:?}"))?;
            // Still must refuse Sync ack until covering atomic commitment slot is published!
            let withheld_before_slot =
                ws.acknowledge_sync(s2) == Err(WitnessError::PrefixNotStable);
            let committed = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            let acked_after_both = committed == s2 && ws.acknowledge_sync(s2).is_ok();
            ws.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(withheld_before_prefix && withheld_before_slot && acked_after_both) {
                return Err("fos-coi0 Sync durability prefix gating failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-coi0\",\"case\":\"{case_id}\",\"withheld_before_prefix\":true,\"withheld_before_slot\":true,\"acked_after_both\":true}}"
            );
            Ok(())
        }
        "fos-5iim-damaged-peer-commitment-demands-repair-no-silent-shorten" => {
            let mut ws = WitnessStore::new(42, 32, 8);
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g1",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g2",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            // Damage alternate slot 1 and lose its successor tail -> MUST demand repair!
            ws.inject_damage_peer_slot_and_lose_tail(1)
                .map_err(|e| format!("{e:?}"))?;
            if ws.recover_after_power_loss() != Err(WitnessError::IntegrityRepairRequired) {
                return Err("damaged peer slot was silently accepted as shorter chain".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-5iim\",\"case\":\"{case_id}\",\"repair_evidence_demanded\":true,\"silent_shorten_refused\":true}}"
            );
            Ok(())
        }
        "fos-uh8b-interrupted-checkpoint-preserves-unresolved-intent" => {
            let mut ws = WitnessStore::new(42, 32, 8);
            let s1 = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::EffectIntent(777),
                    b"intent-777",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            // Interrupt alternate checkpoint publication mid-flight -> segment 1 remains PINNED!
            let _ = ws
                .rotate_checkpoint(s1, true)
                .map_err(|e| format!("{e:?}"))?;
            let reclaim_blocked_unpinned = ws.reclaim_segment(1)
                == Err(WitnessError::UnresolvedIntentPinned { intent_id: 777 });
            let (intents, cnt) = ws
                .recover_unresolved_intents()
                .map_err(|e| format!("{e:?}"))?;
            let intent_recovered = cnt == 1 && intents[0] == 777;
            // Now publish complete checkpoint covering s1 -> segment 1 can be reclaimed safely while intent stays recoverable!
            let _ = ws
                .rotate_checkpoint(s1, false)
                .map_err(|e| format!("{e:?}"))?;
            let reclaimed = ws.reclaim_segment(1).map_err(|e| format!("{e:?}"))?;
            let (intents2, cnt2) = ws
                .recover_unresolved_intents()
                .map_err(|e| format!("{e:?}"))?;
            let reclaim_after_ckpt_ok = reclaimed == 1 && cnt2 == 1 && intents2[0] == 777;
            // Regression: an UNFLUSHED receipt in segment 2 MUST NOT allow reclaiming segment 1's
            // uncheckpointed intent (otherwise a crash drops the receipt and loses the intent!).
            let mut ws_unflushed = WitnessStore::new(42, 32, 8);
            let _ = ws_unflushed
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::EffectIntent(888),
                    b"intent-888",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws_unflushed
                .publish_commit_slot(true)
                .map_err(|e| format!("{e:?}"))?;
            ws_unflushed.advance_segment();
            let _ = ws_unflushed
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::EffectReceipt(888),
                    b"receipt-888-volatile",
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if ws_unflushed.reclaim_segment(1)
                != Err(WitnessError::UnresolvedIntentPinned { intent_id: 888 })
            {
                return Err(
                    "fos-uh8b unflushed volatile receipt prematurely allowed segment reclamation"
                        .into(),
                );
            }
            if !(reclaim_blocked_unpinned && intent_recovered && reclaim_after_ckpt_ok) {
                return Err("fos-uh8b checkpoint/unresolved-intent pinning failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-uh8b\",\"case\":\"{case_id}\",\"reclaim_blocked_unpinned\":true,\"intent_recovered\":true,\"reclaim_after_ckpt_ok\":true}}"
            );
            Ok(())
        }
        "fos-cvnm-filtered-read-excludes-hidden-and-warm-journal-anchored" => {
            let mut ws = WitnessStore::new(42, 32, 8);
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0x01,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"PUBLIC_OK",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0x80,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"TOP_SECRET_HIDDEN",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            let visible = ws
                .read_filtered(0x01, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let hidden_excluded = visible.len() == 1
                && visible.as_slice()[0].label_conf == 0x01
                && &visible.as_slice()[0].payload[..9] == b"PUBLIC_OK";
            let warm_journal_matched = ws.verify_warm_journal_anchor().is_ok();
            if !(hidden_excluded && warm_journal_matched) {
                return Err("fos-cvnm filtered read or warm boot-journal anchor failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-cvnm\",\"case\":\"{case_id}\",\"hidden_excluded\":true,\"warm_journal_matched\":true}}"
            );
            Ok(())
        }
        "fos-1zpm-power-loss-roll-forward-group-41-above-slot-40-once" => {
            let mut ws = WitnessStore::new(42, 64, 8);
            for i in 1..=40u64 {
                let _ = ws
                    .append_framed(
                        42,
                        42,
                        1,
                        1,
                        0,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        &i.to_le_bytes(),
                        true,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
            }
            let c40 = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            // Flush group 41 above commitment slot 40 WITHOUT publishing slot 41, plus an unflushed 42!
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    &41u64.to_le_bytes(),
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::Ordinary,
                    &42u64.to_le_bytes(),
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let rep1 = ws
                .recover_after_power_loss()
                .map_err(|e| format!("{e:?}"))?;
            let rep2 = ws
                .recover_after_power_loss()
                .map_err(|e| format!("{e:?}"))?;
            ws.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if c40 != 40
                || rep1.recovered_seq != 41
                || rep1.rolled_forward_count != 1
                || rep2.recovered_seq != 41
                || rep2.rolled_forward_count != 0
            {
                return Err(format!(
                    "fos-1zpm recovery mismatch: rep1={rep1:?} rep2={rep2:?}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-1zpm\",\"case\":\"{case_id}\",\"recovered_seq\":41,\"rolled_forward_once\":1,\"second_recovery_delta\":0}}"
            );
            Ok(())
        }
        "fos-gmu0o-5-mmr-full-tree-parity-and-tamper-refusals" => {
            use fos_nucleus_region::bootfs::blake3_hash;
            use fos_nucleus_region::witness::{
                MmrEngine, compute_mmr_full_tree, verify_mmr_consistency_proof,
                verify_mmr_inclusion_proof,
            };
            let stream_a = 11u64;
            let stream_b = 22u64;
            let mut eng_a = MmrEngine::new(stream_a);
            let mut eng_b = MmrEngine::new(stream_b);
            let mut leaves: Vec<[u8; 32]> = Vec::new();
            let mut roots: Vec<[u8; 32]> = Vec::new();
            for n in 1u64..=33 {
                let mut msg = [0u8; 16];
                msg[..8].copy_from_slice(&stream_a.to_le_bytes());
                msg[8..16].copy_from_slice(&n.to_le_bytes());
                let rh = blake3_hash(&msg);
                leaves.push(rh);
                let inc = eng_a
                    .append_leaf(&rh, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = eng_b
                    .append_leaf(&rh, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let full = compute_mmr_full_tree(stream_a, &leaves, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if inc.mmr_root != full.mmr_root
                    || inc.frontier_hash != full.frontier_hash
                    || inc.peaks_slice() != full.peaks_slice()
                {
                    return Err(format!("mmr full-tree mismatch at n={n}"));
                }
                roots.push(inc.mmr_root);
            }
            for &(old_n, new_n) in &[(1u64, 33), (2, 16), (3, 11), (7, 17), (16, 32), (17, 33)] {
                let cp = eng_a
                    .consistency_proof_between(old_n, new_n)
                    .map_err(|e| format!("{e:?}"))?;
                verify_mmr_consistency_proof(
                    stream_a,
                    old_n,
                    &roots[(old_n - 1) as usize],
                    new_n,
                    &roots[(new_n - 1) as usize],
                    &cp,
                )
                .map_err(|e| format!("{e:?}"))?;
            }
            let front_a = eng_a.frontier();
            let front_b = eng_b.frontier();
            let proof = eng_a
                .inclusion_proof_at(5, 33)
                .map_err(|e| format!("{e:?}"))?;
            verify_mmr_inclusion_proof(stream_a, &leaves[5], 33, &front_a.mmr_root, &proof)
                .map_err(|e| format!("{e:?}"))?;
            let swapped_leaf_refused =
                verify_mmr_inclusion_proof(stream_a, &leaves[6], 33, &front_a.mmr_root, &proof)
                    == Err(WitnessError::MmrRootMismatch);
            let mut bad_h = proof;
            bad_h.siblings[0].height = 3;
            let wrong_height_refused =
                verify_mmr_inclusion_proof(stream_a, &leaves[5], 33, &front_a.mmr_root, &bad_h)
                    == Err(WitnessError::InvalidMmrHeight);
            let mut trunc_f = proof;
            trunc_f.peak_count -= 1;
            let truncated_frontier_refused =
                verify_mmr_inclusion_proof(stream_a, &leaves[5], 33, &front_a.mmr_root, &trunc_f)
                    == Err(WitnessError::TruncatedFrontier);
            let cross_stream_refused = front_a.mmr_root != front_b.mmr_root
                && verify_mmr_inclusion_proof(stream_a, &leaves[5], 33, &front_b.mmr_root, &proof)
                    == Err(WitnessError::MmrRootMismatch)
                && verify_mmr_inclusion_proof(stream_b, &leaves[5], 33, &front_b.mmr_root, &proof)
                    == Err(WitnessError::StreamMismatch);
            if !(swapped_leaf_refused
                && wrong_height_refused
                && truncated_frontier_refused
                && cross_stream_refused)
            {
                return Err("fos-gmu0o.5 MMR tamper control failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.5\",\"case\":\"{case_id}\",\"full_tree_matched\":true,\"swapped_leaf_refused\":true,\"wrong_height_refused\":true,\"truncated_frontier_refused\":true,\"cross_stream_refused\":true}}"
            );
            Ok(())
        }
        "fos-gmu0o-5-post-truncation-old-signed-head-and-consistency" => {
            use fos_nucleus_region::bootfs::blake3_hash;
            use fos_nucleus_region::witness::{
                MmrEngine, verify_mmr_consistency_proof, verify_mmr_inclusion_proof,
            };
            let stream_id = 33u64;
            let mut eng = MmrEngine::new(stream_id);
            let mut leaves: Vec<[u8; 32]> = Vec::new();
            for n in 1u64..=37 {
                let rh = blake3_hash(&n.to_le_bytes());
                leaves.push(rh);
                let _ = eng
                    .append_leaf(&rh, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let old20 = eng.frontier_at(20).map_err(|e| format!("{e:?}"))?;
            let old32 = eng.frontier_at(32).map_err(|e| format!("{e:?}"))?;
            let cur37 = eng.frontier();
            let dropped = eng
                .truncate_prefix(16, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p17_at_20 = eng
                .inclusion_proof_at(17, 20)
                .map_err(|e| format!("{e:?}"))?;
            verify_mmr_inclusion_proof(stream_id, &leaves[17], 20, &old20.mmr_root, &p17_at_20)
                .map_err(|e| format!("{e:?}"))?;
            let p17_at_37 = eng
                .inclusion_proof_at(17, 37)
                .map_err(|e| format!("{e:?}"))?;
            verify_mmr_inclusion_proof(stream_id, &leaves[17], 37, &cur37.mmr_root, &p17_at_37)
                .map_err(|e| format!("{e:?}"))?;
            let cp = eng
                .consistency_proof_between(20, 32)
                .map_err(|e| format!("{e:?}"))?;
            verify_mmr_consistency_proof(stream_id, 20, &old20.mmr_root, 32, &old32.mmr_root, &cp)
                .map_err(|e| format!("{e:?}"))?;
            if dropped == 0 {
                return Err("truncation dropped zero internal nodes".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.5\",\"case\":\"{case_id}\",\"nodes_dropped_nonzero\":true,\"retained_verifies_old_head\":true,\"consistency_after_truncation\":true}}"
            );
            Ok(())
        }
        "fos-gmu0o-5-frontier-before-commit-recompute-recovery-and-legacy-no-root" => {
            let mut ws = WitnessStore::new_for_stream(9, 42, 64, 8);
            for i in 1u64..=5 {
                let _ = ws
                    .append_framed(
                        42,
                        42,
                        1,
                        1,
                        0,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        &i.to_le_bytes(),
                        true,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
            }
            ws.inject_unflushed_frontier(4);
            let unflushed_frontier_refused =
                ws.publish_commit_slot(true) == Err(WitnessError::FrontierNotFlushed);
            let _ = ws.flush_frontier_prefix().map_err(|e| format!("{e:?}"))?;
            let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
            ws.inject_corrupt_persisted_frontier()
                .map_err(|e| format!("{e:?}"))?;
            let corrupt_frontier_rejected =
                ws.recover_after_power_loss() == Err(WitnessError::IntegrityRepairRequired);
            let _ = ws.flush_frontier_prefix().map_err(|e| format!("{e:?}"))?;
            ws.inject_truncated_persisted_frontier()
                .map_err(|e| format!("{e:?}"))?;
            let truncated_frontier_rejected =
                ws.recover_after_power_loss() == Err(WitnessError::IntegrityRepairRequired);
            let _ = ws.flush_frontier_prefix().map_err(|e| format!("{e:?}"))?;
            let clean_rep = ws
                .recover_after_power_loss()
                .map_err(|e| format!("{e:?}"))?;

            let mut legacy = WitnessStore::new_for_stream(12, 42, 32, 8);
            for i in 1u64..=3 {
                let _ = legacy
                    .append_framed(
                        42,
                        42,
                        1,
                        1,
                        0,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        &i.to_le_bytes(),
                        true,
                        &mut alloc,
                    )
                    .map_err(|e| format!("{e:?}"))?;
            }
            let _ = legacy
                .publish_legacy_commit_slot(true)
                .map_err(|e| format!("{e:?}"))?;
            let legacy_rep = legacy
                .recover_after_power_loss()
                .map_err(|e| format!("{e:?}"))?;
            let legacy_opens_no_root = !legacy.has_mmr_root()
                && legacy.committed_mmr_root().is_none()
                && !legacy_rep.has_mmr_root;

            if !(unflushed_frontier_refused
                && corrupt_frontier_rejected
                && truncated_frontier_rejected
                && clean_rep.has_mmr_root
                && legacy_opens_no_root)
            {
                return Err("fos-gmu0o.5 frontier/recovery/legacy control failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.5\",\"case\":\"{case_id}\",\"unflushed_frontier_refused\":true,\"corrupt_frontier_rejected\":true,\"truncated_frontier_rejected\":true,\"legacy_opens_no_root\":true}}"
            );
            Ok(())
        }
        "fos-gmu0o-5-crash-cuts-torn-slot-repair-and-ring-overflow-gap" => {
            use fos_nucleus_region::witness::{RingAppendOutcome, compute_mmr_full_tree};
            let mut cuts_verified = 0u64;
            let mut torn_slot_repaired_gen = 0u64;
            let mut all_cut_hashes: Vec<(usize, Vec<[u8; 32]>)> = Vec::new();
            for cut in 0usize..=16 {
                let mut ws = WitnessStore::new_for_stream(27, 42, 64, 8);
                let mut acked: Vec<u64> = Vec::new();
                let mut step = 0usize;
                let mut torn = false;
                let mut next = |limit: usize| -> bool {
                    step += 1;
                    step <= limit
                };
                if next(cut) {
                    let _ = ws
                        .append_framed(
                            42,
                            42,
                            1,
                            1,
                            0,
                            DurabilityClass::Sync,
                            WitnessKind::Ordinary,
                            b"g1-a",
                            false,
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    let _ = ws
                        .append_framed(
                            42,
                            42,
                            1,
                            1,
                            0,
                            DurabilityClass::Sync,
                            WitnessKind::Ordinary,
                            b"g1-b",
                            false,
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.flush_record(1).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.flush_record(2).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    let _ = ws.flush_frontier_prefix().map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.acknowledge_sync(1).map_err(|e| format!("{e:?}"))?;
                    ws.acknowledge_sync(2).map_err(|e| format!("{e:?}"))?;
                    acked.extend_from_slice(&[1, 2]);
                }
                if next(cut) {
                    let _ = ws
                        .append_framed(
                            42,
                            42,
                            1,
                            1,
                            0,
                            DurabilityClass::Sync,
                            WitnessKind::Ordinary,
                            b"g2-c",
                            false,
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    let _ = ws
                        .append_framed(
                            42,
                            42,
                            1,
                            1,
                            0,
                            DurabilityClass::Sync,
                            WitnessKind::Ordinary,
                            b"g2-d",
                            false,
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.flush_record(3).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.flush_record(4).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    let _ = ws.flush_frontier_prefix().map_err(|e| format!("{e:?}"))?;
                }
                if cut == 13 {
                    ws.inject_torn_peer_slot_preserving_group(1)
                        .map_err(|e| format!("{e:?}"))?;
                    torn = true;
                }
                if next(cut) && !torn {
                    // normal pass-through for torn slot cut
                }
                if next(cut) {
                    let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
                }
                if next(cut) {
                    ws.acknowledge_sync(3).map_err(|e| format!("{e:?}"))?;
                    ws.acknowledge_sync(4).map_err(|e| format!("{e:?}"))?;
                    acked.extend_from_slice(&[3, 4]);
                }
                if next(cut) {
                    let _ = ws
                        .append_framed(
                            42,
                            42,
                            1,
                            1,
                            0,
                            DurabilityClass::Sync,
                            WitnessKind::Ordinary,
                            b"g3-e",
                            true,
                            &mut alloc,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = ws.publish_commit_slot(true).map_err(|e| format!("{e:?}"))?;
                    ws.acknowledge_sync(5).map_err(|e| format!("{e:?}"))?;
                    acked.push(5);
                }

                let rep = ws
                    .recover_after_power_loss()
                    .map_err(|e| format!("cut {cut}: {e:?}"))?;
                if torn {
                    if !rep.repaired_torn_slot
                        || !rep.media_fault_recorded
                        || rep.repaired_slot_gen != 3
                    {
                        return Err("torn peer slot did not repair to S+2 with media fault".into());
                    }
                    torn_slot_repaired_gen = rep.repaired_slot_gen;
                }
                for &s in &acked {
                    if s > rep.recovered_seq {
                        return Err(format!("cut {cut} lost acked Sync seq {s}"));
                    }
                }
                let hashes: Vec<[u8; 32]> =
                    ws.records_slice().iter().map(|r| r.record_hash).collect();
                all_cut_hashes.push((cut, hashes.clone()));
                let fresh =
                    compute_mmr_full_tree(27, &hashes, &mut alloc).map_err(|e| format!("{e:?}"))?;
                if ws.mmr_frontier().mmr_root != fresh.mmr_root {
                    return Err(format!("cut {cut} MMR root mismatch"));
                }
                cuts_verified += 1;
            }
            let Some((_, full_hashes)) = all_cut_hashes.last() else {
                return Err("missing final crash cut".into());
            };
            if full_hashes.len() != 5 {
                return Err("unexpected final crash cut length".into());
            }
            for (cut, hashes) in &all_cut_hashes {
                if hashes.as_slice() != &full_hashes[..hashes.len()] {
                    return Err(format!("cut {cut} recovered non-prefix"));
                }
            }

            // Ambiguous 2-group torn peer slot must still refuse.
            let mut ambig = WitnessStore::new_for_stream(28, 42, 32, 8);
            let _ = ambig
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"b",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ambig
                .publish_commit_slot(true)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ambig
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g1",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ambig.seal_flush_group();
            let _ = ambig
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g2",
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = ambig
                .flush_frontier_prefix()
                .map_err(|e| format!("{e:?}"))?;
            ambig
                .inject_torn_peer_slot_preserving_group(1)
                .map_err(|e| format!("{e:?}"))?;
            let ambiguous_refused =
                ambig.recover_after_power_loss() == Err(WitnessError::IntegrityRepairRequired);

            // Forced ring overflow leaves a GapRecord(2) from containment reserve.
            let mut rws = WitnessStore::new_for_stream(29, 42, 1, 4);
            rws.set_ring_capacity(1).map_err(|e| format!("{e:?}"))?;
            let _ = rws
                .append_with_ring_bound(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::Ordinary,
                    b"x1",
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let d1 = rws
                .append_with_ring_bound(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::Ordinary,
                    b"x2",
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let d2 = rws
                .append_with_ring_bound(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Async,
                    WitnessKind::Ordinary,
                    b"x3",
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            rws.flush_record(1).map_err(|e| format!("{e:?}"))?;
            let gap_seq = rws
                .flush_pending_gap_record(42, 42, 1, 1, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let gap_recorded = d1 == RingAppendOutcome::OverflowDropped { total_dropped: 1 }
                && d2 == RingAppendOutcome::OverflowDropped { total_dropped: 2 }
                && gap_seq == Some(2)
                && rws.records_slice().get(1).map(|r| r.kind) == Some(WitnessKind::GapRecord(2));

            if !(cuts_verified == 17
                && torn_slot_repaired_gen == 3
                && ambiguous_refused
                && gap_recorded)
            {
                return Err(
                    "fos-gmu0o.5 crash cuts / torn slot / ring overflow control failed".into(),
                );
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gmu0o.5\",\"case\":\"{case_id}\",\"cuts_verified\":{cuts_verified},\"torn_slot_repaired_gen\":{torn_slot_repaired_gen},\"ambiguous_torn_slot_refused\":true,\"ring_overflow_gap_recorded\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sta01 case `{other}`")),
    }
}

fn cmd_rtm07(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::init_supervisor::{
        InitError, InitSupervisor, RestartPolicy, ServiceManifest,
    };
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-k82z-reject-cycle-and-start-bootstrap-graph-in-order" => {
            // 1. Bootstrap graph with a reverse edge creating a cycle (1 -> 2 -> 3 -> 1)!
            let mut cyc = InitSupervisor::new(0x0F, 1337, Some(4), 16, 8);
            let m1 = ServiceManifest::new(
                1,
                b"devd",
                0x01,
                &[3],
                &[],
                RestartPolicy::Permanent,
                3,
                1000,
                10,
                100,
                true,
                true,
            )
            .map_err(|e| format!("{e:?}"))?;
            let m2 = ServiceManifest::new(
                2,
                b"blockd",
                0x02,
                &[1],
                &[],
                RestartPolicy::Permanent,
                3,
                1000,
                10,
                100,
                true,
                true,
            )
            .map_err(|e| format!("{e:?}"))?;
            let m3 = ServiceManifest::new(
                3,
                b"journal",
                0x04,
                &[2],
                &[],
                RestartPolicy::Permanent,
                3,
                1000,
                10,
                100,
                true,
                true,
            )
            .map_err(|e| format!("{e:?}"))?;
            cyc.register_manifest(m1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            cyc.register_manifest(m2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            cyc.register_manifest(m3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let cycle_rejected = cyc.validate_and_plan_boot_order(&mut alloc)
                == Err(InitError::DependencyCycleDetected);
            let started_on_cycle = cyc.started_service_count();

            // 2. Ambient authority escalation outside init root_rights_mask (0x0F) MUST fail!
            let bad = ServiceManifest::new(
                9,
                b"rogue",
                0xFF,
                &[],
                &[],
                RestartPolicy::Permanent,
                1,
                100,
                10,
                50,
                false,
                false,
            )
            .map_err(|e| format!("{e:?}"))?;
            let ambient_escalation_refused = cyc.register_manifest(bad, &mut alloc)
                == Err(InitError::AmbientAuthorityEscalation { service_id: 9 });

            // 3. Clean §20.9 early set: devd(1) -> blockd(2) -> early_journal(3) -> witnessd(4) -> secretd(5) -> ffsd(6)!
            let mut sup = InitSupervisor::new(0x3F, 1337, Some(4), 32, 8);
            let specs: &[(u64, &[u8], u64, &[u64])] = &[
                (1, b"devd", 0x01, &[]),
                (2, b"blockd", 0x02, &[1]),
                (3, b"early_journal", 0x04, &[2]),
                (4, b"witnessd", 0x08, &[3]),
                (5, b"secretd", 0x10, &[4]),
                (6, b"ffsd", 0x20, &[2, 5]),
            ];
            for &(sid, tag, rights, reqs) in specs {
                let m = ServiceManifest::new(
                    sid,
                    tag,
                    rights,
                    reqs,
                    &[],
                    RestartPolicy::Permanent,
                    3,
                    1000,
                    10,
                    100,
                    true,
                    true,
                )
                .map_err(|e| format!("{e:?}"))?;
                sup.register_manifest(m, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let planned = sup
                .validate_and_plan_boot_order(&mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let early_order_valid = planned == 6 && sup.topo_order() == [1, 2, 3, 4, 5, 6];
            // Starting blockd before devd is Ready MUST fail!
            if sup.start_service(2, 10, &mut alloc)
                != Err(InitError::DependenciesNotReady { service_id: 2 })
            {
                return Err("blockd started before dependency devd was Ready".into());
            }
            let mut tick = 10u64;
            for &sid in &[1u64, 2, 3, 4, 5, 6] {
                let _ = sup
                    .start_service(sid, tick, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                tick += 5;
                sup.signal_ready(sid, tick, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                tick += 5;
            }
            let handles_attenuated = sup
                .service_slot(2)
                .is_some_and(|s| s.granted_rights_mask == 0x02)
                && sup
                    .service_slot(6)
                    .is_some_and(|s| s.granted_rights_mask == 0x20);
            sup.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(cycle_rejected
                && started_on_cycle == 0
                && ambient_escalation_refused
                && early_order_valid
                && handles_attenuated)
            {
                return Err("fos-k82z startup graph or attenuation check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-k82z\",\"case\":\"{case_id}\",\"cycle_rejected\":true,\"started_on_cycle\":0,\"ambient_escalation_refused\":true,\"early_order_valid\":true,\"handles_attenuated\":true}}"
            );
            Ok(())
        }
        "fos-psn9-non-overlapping-restart-under-tight-audit-reserve" => {
            // Ordinary capacity = 8, non-borrowable init reserve = 8!
            let mut sup = InitSupervisor::new(0x0F, 0xCAFE_1234, Some(4), 8, 8);
            for &(sid, tag, rights, reqs) in &[
                (1u64, &b"devd"[..], 0x01u64, &[][..]),
                (2u64, &b"blockd"[..], 0x02u64, &[1u64][..]),
                (4u64, &b"witnessd"[..], 0x08u64, &[2u64][..]),
            ] {
                let m = ServiceManifest::new(
                    sid,
                    tag,
                    rights,
                    reqs,
                    &[],
                    RestartPolicy::Permanent,
                    3,
                    10_000,
                    20,
                    200,
                    true,
                    true,
                )
                .map_err(|e| format!("{e:?}"))?;
                sup.register_manifest(m, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let _ = sup
                .validate_and_plan_boot_order(&mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            for &sid in &[1u64, 2, 4] {
                let _ = sup
                    .start_service(sid, 10, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                sup.signal_ready(sid, 15, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }
            // Stop witnessd, then saturate ALL remaining ordinary audit slots!
            sup.stop_service(4, 20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            while sup.emit_ordinary_audit(25, 99, &mut alloc).is_ok() {}
            let ordinary_full_refused =
                sup.emit_ordinary_audit(26, 99, &mut alloc) == Err(InitError::OrdinaryAuditFull);

            // Fault blockd while witnessd is stopped and ordinary slots are 100% FULL!
            let old_reg = sup
                .fault_service(2, 30, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Overlapping restart BEFORE predecessor region closes MUST fail!
            let overlap_refused = sup.spawn_replacement(2, 100, &mut alloc)
                == Err(InitError::PredecessorRegionNotClosed {
                    service_id: 2,
                    old_region_id: old_reg,
                });
            // Complete predecessor region closure -> wait for seeded back-off -> spawn replacement via reserve!
            let earliest = sup
                .complete_region_closure(2, old_reg, 40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let new_reg = sup
                .spawn_replacement(2, earliest, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            sup.signal_ready(2, earliest + 5, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let drained = sup.drain_to_serial_sink();
            let sit = sup.situation_slice();
            let slot2 = sup.service_slot(2).ok_or("missing blockd slot")?;
            sup.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(ordinary_full_refused
                && overlap_refused
                && new_reg != old_reg
                && sit.recursive_witness_waits == 0
                && sit.posture_audit_volatile
                && !sit.durable_anchor_available
                && drained > 0
                && slot2.max_concurrent_instances == 1)
            {
                return Err(format!("fos-psn9 supervision check failed: sit={sit:?}"));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-psn9\",\"case\":\"{case_id}\",\"ordinary_full_refused\":true,\"overlap_refused\":true,\"restarted_after_closure\":true,\"recursive_witness_waits\":0,\"posture_audit_volatile\":true,\"drained_serial_lines\":{},\"max_concurrent_instances\":1}}",
                sit.drained_serial_lines
            );
            Ok(())
        }
        other => Err(format!("unknown rtm07 case `{other}`")),
    }
}

fn cmd_sto01(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::block_ring::{
        BlockDeviceRuntime, BlockError, BlockOp, BlockSqe, BlockStatus, GptPartitionSpec,
        IoPriority, SIM_BLOCK_BYTES, VOL_RIGHT_FLUSH, VOL_RIGHT_READ, VOL_RIGHT_WRITE,
        build_gpt_fixture, parse_gpt_slice,
    };
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-lnzf-gpt-parse-retired-volume-gen-and-exclusive-writer" => {
            let parts = [
                GptPartitionSpec {
                    slot_index: 0,
                    type_guid: [1u8; 16],
                    unique_guid: [0x11; 16],
                    first_lba: 2,
                    last_lba: 11,
                },
                GptPartitionSpec {
                    slot_index: 1,
                    type_guid: [2u8; 16],
                    unique_guid: [0x22; 16],
                    first_lba: 12,
                    last_lba: 21,
                },
            ];
            let gpt_raw =
                build_gpt_fixture(32, &parts, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let parsed = parse_gpt_slice(gpt_raw.as_slice(), 32, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let gpt_parsed = parsed.len() == 2 && parsed.as_slice()[0].block_count() == 10;

            let mut dev = BlockDeviceRuntime::try_new(1, 1, 32, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let p0 = parsed.as_slice()[0];
            let old_cap = dev
                .mint_or_replace_volume(
                    0,
                    p0.first_lba,
                    p0.block_count(),
                    VOL_RIGHT_READ | VOL_RIGHT_WRITE,
                    Some(1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Overlapping whole-device second writer MUST be refused!
            let second_writer_refused = dev.mint_or_replace_volume(
                9,
                0,
                32,
                VOL_RIGHT_READ | VOL_RIGHT_WRITE,
                Some(2),
                &mut alloc,
            ) == Err(BlockError::ExclusiveWriterConflict);
            // Reuse slot 0 for a SMALLER volume (4 blocks) -> retires old_cap.volume_gen!
            let new_cap = dev
                .mint_or_replace_volume(
                    0,
                    p0.first_lba,
                    4,
                    VOL_RIGHT_READ | VOL_RIGHT_WRITE,
                    Some(3),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let mut dst = [0xAAu8; SIM_BLOCK_BYTES];
            let c_old = dev
                .submit_read(
                    0,
                    BlockSqe {
                        op: BlockOp::Read,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: old_cap.slot_index,
                        volume_gen: old_cap.volume_gen,
                        lba: 0, // even INSIDE the new smaller range!
                        blocks: 1,
                        region_id: 1,
                        trace_id: 1,
                        user_data: 0xDEAD_0001,
                    },
                    &mut dst,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let c_new = dev
                .submit_read(
                    0,
                    BlockSqe {
                        op: BlockOp::Read,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: new_cap.slot_index,
                        volume_gen: new_cap.volume_gen,
                        lba: 0,
                        blocks: 1,
                        region_id: 1,
                        trace_id: 2,
                        user_data: 0x600D_0002,
                    },
                    &mut dst,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            dev.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(gpt_parsed
                && second_writer_refused
                && c_old.status == BlockStatus::Denied
                && c_new.status == BlockStatus::Ok)
            {
                return Err("fos-lnzf GPT/generation/exclusive-writer check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-lnzf\",\"case\":\"{case_id}\",\"gpt_parsed\":true,\"retired_gen_refused\":true,\"second_writer_refused\":true,\"new_gen_allowed\":true}}"
            );
            Ok(())
        }
        "fos-bvm7-two-block-read-at-last-lba-out-of-range-untouched" => {
            let mut dev = BlockDeviceRuntime::try_new(1, 1, 16, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            dev.register_region_budget(7, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vol = dev
                .mint_or_replace_volume(0, 2, 4, VOL_RIGHT_READ, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Two-block read starting at last permitted block (lba = 3 of 4-block volume -> [3..5]!)
            let sentinel = [0x5Au8; SIM_BLOCK_BYTES * 2];
            let mut dest = sentinel;
            let c_oor = dev
                .submit_read(
                    0,
                    BlockSqe {
                        op: BlockOp::Read,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 3,
                        blocks: 2,
                        region_id: 7,
                        trace_id: 10,
                        user_data: 0xBEEF_4242,
                    },
                    &mut dest,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Region 7 budget was limit=1 -> next Normal op MUST be Throttled!
            let c_thr = dev
                .submit_read(
                    0,
                    BlockSqe {
                        op: BlockOp::Read,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 0,
                        blocks: 1,
                        region_id: 7,
                        trace_id: 11,
                        user_data: 0xBEEF_4243,
                    },
                    &mut dest[..SIM_BLOCK_BYTES],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Priority sort: Cleanup < Deadline < Normal!
            let mut batch = [
                BlockSqe {
                    op: BlockOp::Read,
                    flags: 0,
                    priority: IoPriority::Normal,
                    volume_slot: 0,
                    volume_gen: 1,
                    lba: 0,
                    blocks: 1,
                    region_id: 1,
                    trace_id: 1,
                    user_data: 3,
                },
                BlockSqe {
                    op: BlockOp::Read,
                    flags: 0,
                    priority: IoPriority::Cleanup,
                    volume_slot: 0,
                    volume_gen: 1,
                    lba: 0,
                    blocks: 1,
                    region_id: 1,
                    trace_id: 2,
                    user_data: 1,
                },
                BlockSqe {
                    op: BlockOp::Read,
                    flags: 0,
                    priority: IoPriority::Deadline,
                    volume_slot: 0,
                    volume_gen: 1,
                    lba: 0,
                    blocks: 1,
                    region_id: 1,
                    trace_id: 3,
                    user_data: 2,
                },
            ];
            BlockDeviceRuntime::sort_dispatch_batch(&mut batch);
            let priority_order_valid =
                batch[0].user_data == 1 && batch[1].user_data == 2 && batch[2].user_data == 3;
            if !(c_oor.status == BlockStatus::OutOfRange
                && c_oor.user_data == 0xBEEF_4242
                && dest == sentinel
                && c_thr.status == BlockStatus::Throttled
                && priority_order_valid)
            {
                return Err("fos-bvm7 OutOfRange/throttle/priority check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-bvm7\",\"case\":\"{case_id}\",\"out_of_range_returned\":true,\"user_data_preserved\":true,\"dest_untouched\":true,\"throttled_on_exhaustion\":true,\"priority_order_valid\":true}}"
            );
            Ok(())
        }
        "fos-gla2-delayed-shard-persistence-holds-volume-flush" => {
            let mut dev = BlockDeviceRuntime::try_new(1, 1, 16, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vol = dev
                .mint_or_replace_volume(
                    0,
                    2,
                    8,
                    VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH,
                    Some(1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (tid_opt, w_cqe) = dev
                .submit_write_block(
                    0,
                    BlockSqe {
                        op: BlockOp::Write,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 1,
                        blocks: 1,
                        region_id: 1,
                        trace_id: 1,
                        user_data: 0xAA11_0001,
                    },
                    [0x77u8; SIM_BLOCK_BYTES],
                    true, // delay persistence!
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let tid = tid_opt.ok_or("missing write transfer id")?;
            let write_user_data_matched =
                w_cqe.is_some_and(|c| c.status == BlockStatus::Ok && c.user_data == 0xAA11_0001);
            // Submit Flush on shard 1 -> MUST be HELD (`Ok(None)`) while shard 0 write is unpersisted!
            let f_held = dev
                .submit_flush(
                    1,
                    BlockSqe {
                        op: BlockOp::Flush,
                        flags: 0,
                        priority: IoPriority::Deadline,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 0,
                        blocks: 0,
                        region_id: 1,
                        trace_id: 2,
                        user_data: 0xBB22_0002,
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let flush_held_before_persist = f_held.is_none();
            let released = dev
                .confirm_shard_persistence(tid, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let flush_cqe = dev.completions().last().copied();
            let flush_released_after_persist = released == 1;
            let flush_user_data_matched = flush_cqe
                .is_some_and(|c| c.status == BlockStatus::Ok && c.user_data == 0xBB22_0002);
            dev.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(write_user_data_matched
                && flush_held_before_persist
                && flush_released_after_persist
                && flush_user_data_matched)
            {
                return Err("fos-gla2 delayed shard flush ordering failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gla2\",\"case\":\"{case_id}\",\"flush_held_before_persist\":true,\"flush_released_after_persist\":true,\"write_user_data_matched\":true,\"flush_user_data_matched\":true}}"
            );
            Ok(())
        }
        "fos-r8vi-driver-loss-fences-writer-until-transfer-retired" => {
            let mut dev = BlockDeviceRuntime::try_new(1, 1, 16, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vol = dev
                .mint_or_replace_volume(
                    0,
                    2,
                    8,
                    VOL_RIGHT_READ | VOL_RIGHT_WRITE,
                    Some(1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (tid_opt, _) = dev
                .submit_write_block(
                    0,
                    BlockSqe {
                        op: BlockOp::Write,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 0,
                        blocks: 1,
                        region_id: 1,
                        trace_id: 1,
                        user_data: 0xCC01,
                    },
                    [0x33u8; SIM_BLOCK_BYTES],
                    true,
                    true, // leave transfer in flight in hardware!
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let tid = tid_opt.ok_or("missing in-flight transfer id")?;
            let _ = dev.inject_driver_loss().map_err(|e| format!("{e:?}"))?;
            // New submissions fenced (`DeviceGone`) AND successor driver refused while transfer unretired!
            let (_, fenced_cqe) = dev
                .submit_write_block(
                    0,
                    BlockSqe {
                        op: BlockOp::Write,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        lba: 1,
                        blocks: 1,
                        region_id: 1,
                        trace_id: 2,
                        user_data: 0xCC02,
                    },
                    [0x44u8; SIM_BLOCK_BYTES],
                    false,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let submissions_fenced =
                fenced_cqe.is_some_and(|c| c.status == BlockStatus::DeviceGone);
            let successor_refused_while_unretired =
                dev.admit_successor_driver() == Err(BlockError::OutstandingTransferNotRetired);
            // Prove hardware retirement -> successor driver admitted cleanly!
            dev.resolve_fenced_transfer(tid, true)
                .map_err(|e| format!("{e:?}"))?;
            let next_gen = dev.admit_successor_driver().map_err(|e| format!("{e:?}"))?;
            let successor_admitted_after_retire = next_gen == 2;

            // Separate device testing UNCERTAIN retirement -> quarantines affected volume & blocks successor!
            let mut qdev = BlockDeviceRuntime::try_new(1, 2, 16, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let qvol = qdev
                .mint_or_replace_volume(
                    0,
                    2,
                    8,
                    VOL_RIGHT_READ | VOL_RIGHT_WRITE,
                    Some(1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (qtid_opt, _) = qdev
                .submit_write_block(
                    0,
                    BlockSqe {
                        op: BlockOp::Write,
                        flags: 0,
                        priority: IoPriority::Normal,
                        volume_slot: qvol.slot_index,
                        volume_gen: qvol.volume_gen,
                        lba: 0,
                        blocks: 1,
                        region_id: 1,
                        trace_id: 1,
                        user_data: 0xDD01,
                    },
                    [0x55u8; SIM_BLOCK_BYTES],
                    true,
                    true,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = qdev.inject_driver_loss().map_err(|e| format!("{e:?}"))?;
            let uncertain_retirement_quarantined = qdev
                .resolve_fenced_transfer(qtid_opt.unwrap(), false)
                == Err(BlockError::DriverFencedOrQuarantined)
                && qdev.admit_successor_driver() == Err(BlockError::DriverFencedOrQuarantined);
            if !(submissions_fenced
                && successor_refused_while_unretired
                && successor_admitted_after_retire
                && uncertain_retirement_quarantined)
            {
                return Err("fos-r8vi driver loss fencing/retirement/quarantine failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-r8vi\",\"case\":\"{case_id}\",\"submissions_fenced\":true,\"successor_refused_while_unretired\":true,\"successor_admitted_after_retire\":true,\"uncertain_retirement_quarantined\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sto01 case `{other}`")),
    }
}

fn cmd_gft03(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::graft_tier0::{
        ANON_PAGE_BYTES, ConsoleIoctlReply, ECHILD, EINTR, ENOSYS, ENOTTY, EPERM, GraftError,
        GraftTier0Runtime, GraftZoneExec, IOCTL_TCGETS, IOCTL_TIOCGWINSZ, POLLHUP, POLLIN,
        PagePerm, ProcessPersona, SEALED_GATEWAY_ADDR, Tier0Call, UserAddressSpace,
        decode_probed_syscall,
        linux_abi::common::{itimer::ITIMER_REAL, signal::SIGALRM},
        process_calls::Outcome,
    };
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-kbxa-raw-trap-enosys-and-gap-record" => {
            let mut rt = GraftTier0Runtime::new();
            let p_x86 = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let p_arm = rt
                .spawn_process(
                    0,
                    TargetIsa::Aarch64,
                    ProcessPersona::PureLinux,
                    2,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let r_x86 = rt
                .dispatch_raw_trap(p_x86, 9999, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let r_arm = rt
                .dispatch_raw_trap(p_arm, 8888, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let gaps = rt.gap_records();
            let ok = r_x86 == -ENOSYS
                && r_arm == -ENOSYS
                && gaps.len() == 2
                && gaps[0].isa == TargetIsa::X86_64
                && gaps[0].syscall_nr == 9999
                && gaps[1].isa == TargetIsa::Aarch64
                && gaps[1].syscall_nr == 8888;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !ok {
                return Err("fos-kbxa unsupported trap gap recording failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-kbxa\",\"case\":\"{case_id}\",\"enosys_returned\":true,\"gap_recorded_x86\":true,\"gap_recorded_arm\":true}}"
            );
            Ok(())
        }
        "fos-6nzp-leader-exit-surviving-child-and-pipe-lifetime" => {
            let mut rt = GraftTier0Runtime::new();
            let leader = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (r_fd, w_fd) = rt
                .sys_pipe2(leader, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let child = rt
                .sys_fork(leader, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = rt
                .pipe_write(leader, w_fd, b"SURVIVE")
                .map_err(|e| format!("{e:?}"))?;
            let surviving = rt.sys_exit(leader, 0).map_err(|e| format!("{e:?}"))?;
            // Child still holds pipe open -> reads data cleanly, then closes write end -> clean EOF!
            let mut buf = [0u8; 16];
            let n = rt
                .pipe_read(child, r_fd, &mut buf)
                .map_err(|e| format!("{e:?}"))?;
            rt.sys_close(child, w_fd).map_err(|e| format!("{e:?}"))?;
            let eof = rt
                .pipe_read(child, r_fd, &mut buf)
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(surviving == 1 && n == 7 && &buf[..7] == b"SURVIVE" && eof == 0) {
                return Err("fos-6nzp launch leader exit / pipe lifetime failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-6nzp\",\"case\":\"{case_id}\",\"surviving_children\":1,\"pipe_usable_after_leader_exit\":true,\"eof_after_final_close\":true}}"
            );
            Ok(())
        }
        "fos-8sgz-fd-reuse-prevents-stale-watch-readiness" => {
            let mut rt = GraftTier0Runtime::new();
            let pid = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let ep = rt
                .open_epoll(pid, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (r1, w1) = rt
                .sys_pipe2(pid, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.epoll_add(pid, ep, r1, POLLIN, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Close r1, then open a brand-new pipe reusing exact fd number `r1`!
            rt.sys_close(pid, r1).map_err(|e| format!("{e:?}"))?;
            let (r2, _w2) = rt
                .sys_pipe2(pid, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let fd_reused_exact = r2 == r1;
            // Write to OLD w1 (or close old w1) -> epoll MUST report ZERO events on reused fd r2!
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing to closed pipe write-end intentionally probes EPIPE / zero stale epoll wake"
            )]
            let _ = rt.pipe_write(pid, w1, b"OLD_DATA");
            let ready = rt
                .epoll_wait(pid, ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let stale_readiness_blocked = ready.is_empty();
            if !(fd_reused_exact && stale_readiness_blocked) {
                return Err("fos-8sgz FD reuse leaked stale readiness".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-8sgz\",\"case\":\"{case_id}\",\"fd_reused_exact\":true,\"stale_readiness_blocked\":true}}"
            );
            Ok(())
        }
        "fos-onbj-private-anon-madv-dontneed-zero-refault" => {
            let mut rt = GraftTier0Runtime::new();
            let pid = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let anon_a = PAGE_SIZE;
            let anon_b = PAGE_SIZE * 2;
            rt.write_anon_page(pid, anon_a, [0xAA; ANON_PAGE_BYTES], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.write_anon_page(pid, anon_b, [0xBB; ANON_PAGE_BYTES], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.madvise_dontneed(pid, anon_a)
                .map_err(|e| format!("{e:?}"))?;
            let a = rt
                .read_anon_page(pid, anon_a)
                .map_err(|e| format!("{e:?}"))?;
            let b = rt
                .read_anon_page(pid, anon_b)
                .map_err(|e| format!("{e:?}"))?;
            if !(a == [0u8; ANON_PAGE_BYTES] && b == [0xBB; ANON_PAGE_BYTES]) {
                return Err("fos-onbj MADV_DONTNEED discard or neighbor check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-onbj\",\"case\":\"{case_id}\",\"discarded_refaulted_zero\":true,\"neighbor_untouched\":true}}"
            );
            Ok(())
        }
        "fos-tak1-fork-exec-wait4-pipeline-reaped-once" => {
            let mut rt = GraftTier0Runtime::new();
            let shell = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    10,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (r_fd, w_fd) = rt
                .sys_pipe2(shell, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s1 = rt
                .sys_fork(shell, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = rt
                .sys_fork(shell, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.sys_exec(s1, 101).map_err(|e| format!("{e:?}"))?;
            rt.sys_exec(s2, 102).map_err(|e| format!("{e:?}"))?;
            let _ = rt
                .pipe_write(s1, w_fd, b"PIPE_OK")
                .map_err(|e| format!("{e:?}"))?;
            let _ = rt.sys_exit(s1, 11).map_err(|e| format!("{e:?}"))?;
            let mut buf = [0u8; 16];
            let n = rt
                .pipe_read(s2, r_fd, &mut buf)
                .map_err(|e| format!("{e:?}"))?;
            let _ = rt.sys_exit(s2, 22).map_err(|e| format!("{e:?}"))?;
            let mut mem = UserAddressSpace::new();
            let perm = PagePerm {
                read: true,
                write: true,
                exec: false,
            };
            mem.map_page(PAGE_SIZE, perm, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut wait = |want: u64| {
                let args = [want, PAGE_SIZE, 0, 0, 0, 0];
                let waited = rt
                    .sys_wait4(shell, args, &mut mem)
                    .map_err(|e| format!("{e:?}"))?;
                let mut status = [0; 4];
                mem.read_bytes(PAGE_SIZE, &mut status)
                    .map_err(|e| format!("{e:?}"))?;
                Ok::<_, String>((waited, status))
            };
            let (w1, w2, w3) = (wait(s1)?, wait(s2)?, wait(u64::MAX)?);
            if !(n == 7
                && &buf[..7] == b"PIPE_OK"
                && w1 == (Outcome::Return(s1 as i64), [0, 11, 0, 0])
                && w2 == (Outcome::Return(s2 as i64), [0, 22, 0, 0])
                && w3.0 == Outcome::Return(-ECHILD))
            {
                return Err("fos-tak1 fork/exec/wait4 pipeline check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-tak1\",\"case\":\"{case_id}\",\"stage1_reaped_once\":true,\"stage2_reaped_once\":true,\"second_wait_echild\":true}}"
            );
            Ok(())
        }
        "fos-m9w0-signal-interrupts-timed-wait-eintr-and-sigreturn" => {
            // An aarch64 program sleeps for 500 ms, and its alarm rings after 120. The
            // handler leaves the signal's number for it, and spoils a register that the
            // program keeps something in. The program then writes the time that was left,
            // what the sleep returned, that register and the number.
            const KEPT: u32 = 7_777;
            const CODE: u64 = 0x40_0000;
            const SVC: u32 = 0xD400_0001;
            const ZERO: u32 = 31;
            const X20: u32 = 20;
            const STACK: u32 = 31;
            let isa = TargetIsa::Aarch64;
            // mov to, value, and then its next 16 bits.
            let mov = |to: u32, value: u32| 0xD280_0000 | value << 5 | to;
            let more = |to: u32, value: u32| 0xF2A0_0000 | value << 5 | to;
            // The number of the call goes to x8.
            let call = |call: Tier0Call| {
                let mut numbers = 0..512;
                let number = numbers.find(|&nr| decode_probed_syscall(isa, nr) == Some(call));
                mov(8, number.unwrap_or(511) as u32)
            };
            // str from, [base, at], and add to, sp, at.
            let keep =
                |from: u32, base: u32, at: u32| 0xF900_0000 | (at / 8) << 10 | base << 5 | from;
            let place = |to: u32, at: u32| 0x9100_0000 | at << 10 | STACK << 5 | to;
            let handler = [keep(0, X20, 112), mov(19, 1), 0xD65F_03C0];
            let program = [
                // sub sp, sp, 256
                0xD104_03FF,
                place(X20, 0),
                // The handler is on the page behind the headers. No flags, no mask.
                mov(9, PAGE_SIZE_4K as u32),
                more(9, (CODE >> 16) as u32),
                keep(9, STACK, 0),
                keep(ZERO, STACK, 8),
                keep(ZERO, STACK, 16),
                keep(ZERO, STACK, 24),
                mov(0, SIGALRM as u32),
                place(1, 0),
                mov(2, 0),
                mov(3, 8),
                call(Tier0Call::RtSigaction),
                SVC,
                // Once, after 120,000 µs.
                mov(9, 120_000 & 0xFFFF),
                more(9, 120_000 >> 16),
                keep(ZERO, STACK, 32),
                keep(ZERO, STACK, 40),
                keep(ZERO, STACK, 48),
                keep(9, STACK, 56),
                mov(0, ITIMER_REAL as u32),
                place(1, 32),
                mov(2, 0),
                call(Tier0Call::Setitimer),
                SVC,
                // 500,000,000 ns
                mov(9, 500_000_000 & 0xFFFF),
                more(9, 500_000_000 >> 16),
                keep(ZERO, STACK, 64),
                keep(9, STACK, 72),
                mov(19, KEPT),
                place(0, 64),
                place(1, 80),
                call(Tier0Call::Nanosleep),
                SVC,
                keep(0, STACK, 96),
                keep(19, STACK, 104),
                mov(0, 1),
                place(1, 80),
                mov(2, 40),
                call(Tier0Call::Write),
                SVC,
                mov(0, 0),
                call(Tier0Call::ExitGroup),
                SVC,
            ];
            let entry = size_of_val(&handler) as u64;
            let code: Vec<u8> = handler
                .into_iter()
                .chain(program)
                .flat_map(u32::to_le_bytes)
                .collect();
            let rx = PF_R | PF_X;
            let image = build_minimal_elf64_image(
                isa,
                ET_EXEC,
                CODE,
                PAGE_SIZE_4K + entry,
                &code,
                rx,
                false,
                false,
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let rights = Rights::READ.union(Rights::WRITE);
            let mut zone = GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let report = zone
                .exec_static_elf64(
                    image.as_slice(),
                    isa,
                    &["sleeps"],
                    &[],
                    b"",
                    10_000,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let said = report.stdout.as_slice().as_chunks::<8>().0;
            let said: Vec<u64> = said.iter().map(|&word| u64::from_le_bytes(word)).collect();
            let ended = (report.exit_code, report.signal, report.fault);
            let &[seconds, nanos, result, kept, signal] = said.as_slice() else {
                return Err(format!(
                    "fos-m9w0 the program did not get to its end: {said:?} {ended:?}"
                ));
            };
            let interrupted = result as i64 == -EINTR;
            let remaining_ms = seconds * 1_000 + nanos / 1_000_000;
            let restored = (kept, signal, report.exit_code) == (u64::from(KEPT), SIGALRM, Some(0));
            if !(interrupted && remaining_ms == 380 && restored) {
                return Err(format!(
                    "fos-m9w0 interrupted wait or sigreturn failed: {said:?} {ended:?}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-m9w0\",\"case\":\"{case_id}\",\"eintr_returned\":{interrupted},\"remaining_ms\":{remaining_ms},\"frame_restored\":{restored}}}"
            );
            Ok(())
        }
        "fos-pi9y-console-ioctls-and-hybrid-only-gateway" => {
            let mut rt = GraftTier0Runtime::new();
            let linux_p = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let hybrid_p = rt
                .spawn_process(0, TargetIsa::X86_64, ProcessPersona::Hybrid, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tty = rt
                .open_console_tty(linux_p, 24, 80, 0x8A3B, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (reg_fd, _) = rt
                .open_regular_file(linux_p, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tcgets_ok = matches!(
                rt.sys_console_ioctl(linux_p, tty, IOCTL_TCGETS),
                Ok(ConsoleIoctlReply::Termios(t)) if t.c_lflag == 0x8A3B
            );
            let winsize_ok = matches!(
                rt.sys_console_ioctl(linux_p, tty, IOCTL_TIOCGWINSZ),
                Ok(ConsoleIoctlReply::Winsize(w)) if w.ws_row == 24 && w.ws_col == 80
            );
            let non_tty_enotty = rt.sys_console_ioctl(linux_p, reg_fd, IOCTL_TCGETS)
                == Err(GraftError::Errno(ENOTTY));
            // Identical sealed gateway address admits Hybrid ONLY and refuses PureLinux (-EPERM)!
            let pure_linux_refused = rt.enter_native_gateway(linux_p, SEALED_GATEWAY_ADDR)
                == Err(GraftError::Errno(EPERM));
            let hybrid_admitted = rt
                .enter_native_gateway(hybrid_p, SEALED_GATEWAY_ADDR)
                .is_ok();
            if !(tcgets_ok && winsize_ok && non_tty_enotty && pure_linux_refused && hybrid_admitted)
            {
                return Err("fos-pi9y console ioctl or Hybrid gateway check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-pi9y\",\"case\":\"{case_id}\",\"tcgets_ok\":true,\"winsize_ok\":true,\"non_tty_enotty\":true,\"pure_linux_refused\":true,\"hybrid_admitted\":true}}"
            );
            Ok(())
        }
        "fos-0wt7-producer-exit-lock-matrix-and-nested-readiness" => {
            let mut rt = GraftTier0Runtime::new();
            let producer = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    1,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let consumer = rt
                .spawn_process(
                    0,
                    TargetIsa::X86_64,
                    ProcessPersona::PureLinux,
                    2,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (f_fd, _) = rt
                .open_regular_file(producer, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let f_dup = rt
                .dup_fd(producer, f_fd, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Both only keep writers out: one that writes excludes the other kind.
            let posix_lk = rt
                .lock_file(producer, f_fd, (false, false), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ofd_lk = rt
                .lock_file(producer, f_fd, (true, false), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let c_fd = rt
                .pass_fd(producer, f_fd, consumer, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Close duplicate in producer -> POSIX lock drops immediately, OFD lock SURVIVES!
            let both_held = rt.holds_lock(posix_lk) && rt.holds_lock(ofd_lk);
            rt.sys_close(producer, f_dup)
                .map_err(|e| format!("{e:?}"))?;
            let posix_dropped_on_dup_close = !rt.holds_lock(posix_lk);
            let ofd_survived_dup_close = rt.holds_lock(ofd_lk);

            // Nested epoll readiness (`inner_ep` watches pipe read-end, `outer_ep` watches `inner_ep`)!
            let (r_fd, w_fd) = rt
                .sys_pipe2(producer, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let c_rfd = rt
                .pass_fd(producer, r_fd, consumer, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inner_ep = rt
                .open_epoll(consumer, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let outer_ep = rt
                .open_epoll(consumer, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.epoll_add(consumer, inner_ep, c_rfd, POLLIN | POLLHUP, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.epoll_add(consumer, outer_ep, inner_ep, POLLIN, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Exit producer -> closes w_fd (triggering POLLHUP -> inner_ep -> outer_ep!) and producer's f_fd,
            // while consumer still holds c_fd so OFD lock STILL survives until consumer closes c_fd!
            let _ = rt.sys_exit(producer, 0).map_err(|e| format!("{e:?}"))?;
            let outer_ev = rt
                .epoll_wait(consumer, outer_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let nested_hup_propagated = outer_ev.len() == 1
                && outer_ev.as_slice()[0].0 == inner_ep
                && (outer_ev.as_slice()[0].1 & POLLIN) != 0;
            let ofd_still_alive = rt.holds_lock(ofd_lk);
            rt.sys_close(consumer, c_fd).map_err(|e| format!("{e:?}"))?;
            let ofd_dropped_on_final_close = !rt.holds_lock(ofd_lk);
            let _ = w_fd;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(both_held
                && posix_dropped_on_dup_close
                && ofd_survived_dup_close
                && ofd_still_alive
                && ofd_dropped_on_final_close
                && nested_hup_propagated)
            {
                return Err("fos-0wt7 lock survival or nested epoll HUP failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-0wt7\",\"case\":\"{case_id}\",\"posix_dropped_on_dup_close\":true,\"ofd_survived_dup_close\":true,\"ofd_dropped_on_final_close\":true,\"nested_hup_propagated\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown gft03 case `{other}`")),
    }
}

fn cmd_rtm01(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::graft_tier0::ProcessPersona;
    use fos_nucleus_region::hybrid_rtm::{HybridError, HybridRuntime};
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-pq3p-hybrid-cancel-wake-via-current-control-page" => {
            let mut rt = HybridRuntime::new();
            let hyb = rt
                .spawn_worker(10, 1, ProcessPersona::Hybrid, 0x1111, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let lin = rt
                .spawn_worker(20, 1, ProcessPersona::PureLinux, 0x2222, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Pure Linux MUST be refused both gateway entry AND native park/cancel!
            let pure_linux_denied = rt.attempt_native_gateway(20, 1, lin.control_gen)
                == Err(HybridError::PureLinuxGatewayDenied)
                && rt.park_on_native_work(20, 1) == Err(HybridError::PureLinuxGatewayDenied)
                && rt.cancel_hybrid_worker(20, 1, lin.control_gen)
                    == Err(HybridError::PureLinuxGatewayDenied);
            // Park Hybrid worker on native work -> refuse stale generation -> wake via current generation!
            let (_cid, cur_gen) = rt
                .park_on_native_work(10, 1)
                .map_err(|e| format!("{e:?}"))?;
            let stale_gen_refused = rt.cancel_hybrid_worker(10, 1, cur_gen + 99)
                == Err(HybridError::StaleControlGeneration);
            let slot = rt
                .cancel_hybrid_worker(10, 1, cur_gen)
                .map_err(|e| format!("{e:?}"))?;
            let after = rt.worker(10, 1).map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let _ = hyb;
            if !(pure_linux_denied
                && stale_gen_refused
                && !after.parked_on_native
                && slot.cancel_pending
                && slot.woken_count == 1)
            {
                return Err("fos-pq3p Hybrid cancel/wake check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-pq3p\",\"case\":\"{case_id}\",\"pure_linux_denied\":true,\"stale_gen_refused\":true,\"hybrid_woken_once\":true,\"cancel_pending_set\":true}}"
            );
            Ok(())
        }
        "fos-zl1b-fork-new-control-gen-tls-probe-and-vfork-fence" => {
            let mut rt = HybridRuntime::new();
            let parent = rt
                .spawn_worker(10, 1, ProcessPersona::Hybrid, 0xABCD_0001, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // 1. clone thread -> distinct control_page_id & TLS!
            let cloned = rt
                .clone_thread(10, 1, 2, 0xABCD_0002, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let clone_distinct_control_page = cloned.control_page_id != parent.control_page_id
                && cloned.control_gen != parent.control_gen
                && cloned.tls_tp != parent.tls_tp;
            // 2. fork -> probe first child TLS read requires distinct control page AND strictly newer control_gen!
            let forked = rt
                .fork_hybrid(10, 1, 11, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let probe = rt
                .probe_first_tls_read(11, 1)
                .map_err(|e| format!("{e:?}"))?;
            let fork_new_control_gen_on_first_tls_read = probe.control_page_id
                != parent.control_page_id
                && probe.control_gen > parent.control_gen
                && probe.control_gen == forked.control_gen
                && probe.tls_sentinel == forked.tls_sentinel;
            // 3. vfork -> strictly fence gateway access BEFORE exec, suspend parent, then un-fence after exec!
            let vf = rt
                .vfork_hybrid(10, 1, 12, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Un-exec'd vfork child MUST NOT escape the gateway fence via fork/clone/nested vfork!
            if rt.fork_hybrid(12, 1, 99, 1, &mut alloc)
                != Err(HybridError::VforkGatewayFencedBeforeExec)
                || rt.clone_thread(12, 1, 2, 0x9999, &mut alloc)
                    != Err(HybridError::VforkGatewayFencedBeforeExec)
                || rt.vfork_hybrid(12, 1, 98, 1, &mut alloc)
                    != Err(HybridError::VforkGatewayFencedBeforeExec)
            {
                return Err("fos-zl1b vfork child escaped pre-exec fence via child spawn".into());
            }
            // Sibling thread (10, 2) suspended in its own vfork must stay suspended when (12, 1) execs!
            let _vf_sib = rt
                .vfork_hybrid(10, 2, 13, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vfork_gateway_fenced_before_exec = rt.attempt_native_gateway(12, 1, vf.control_gen)
                == Err(HybridError::VforkGatewayFencedBeforeExec)
                && rt
                    .worker(10, 1)
                    .map_err(|e| format!("{e:?}"))?
                    .suspended_for_vfork;
            let after_exec = rt
                .exec_after_vfork(12, 1, ProcessPersona::Hybrid, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if !rt
                .worker(10, 2)
                .map_err(|e| format!("{e:?}"))?
                .suspended_for_vfork
            {
                return Err(
                    "fos-zl1b exec_after_vfork prematurely resumed sibling vfork thread".into(),
                );
            }
            let _ = rt
                .exec_after_vfork(13, 1, ProcessPersona::Hybrid, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let vfork_post_exec_hybrid_allowed = after_exec.control_gen > vf.control_gen
                && rt.attempt_native_gateway(12, 1, vf.control_gen)
                    == Err(HybridError::StaleControlGeneration)
                && rt
                    .attempt_native_gateway(12, 1, after_exec.control_gen)
                    .is_ok();
            let vfork_parent_resumed = !rt
                .worker(10, 1)
                .map_err(|e| format!("{e:?}"))?
                .suspended_for_vfork;
            // Regression: a PureLinux process MUST NEVER escalate to Hybrid via vfork + exec_after_vfork!
            let _pl_parent = rt
                .spawn_worker(20, 1, ProcessPersona::PureLinux, 0xFACE_0001, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let pl_vf = rt
                .vfork_hybrid(20, 1, 21, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if rt.exec_after_vfork(21, 1, ProcessPersona::Hybrid, &mut alloc)
                != Err(HybridError::PureLinuxGatewayDenied)
            {
                return Err(
                    "fos-zl1b PureLinux vfork child escalated to Hybrid via exec_after_vfork"
                        .into(),
                );
            }
            if !rt
                .worker(20, 1)
                .map_err(|e| format!("{e:?}"))?
                .suspended_for_vfork
                || rt.attempt_native_gateway(21, 1, pl_vf.control_gen)
                    != Err(HybridError::PureLinuxGatewayDenied)
            {
                return Err(
                    "fos-zl1b failed PureLinux escalation corrupted parent/child state".into(),
                );
            }
            let pl_exec = rt
                .exec_after_vfork(21, 1, ProcessPersona::PureLinux, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if pl_exec.persona != ProcessPersona::PureLinux
                || rt
                    .worker(20, 1)
                    .map_err(|e| format!("{e:?}"))?
                    .suspended_for_vfork
                || rt.attempt_native_gateway(21, 1, pl_exec.control_gen)
                    != Err(HybridError::PureLinuxGatewayDenied)
            {
                return Err("fos-zl1b PureLinux vfork exec_after_vfork check failed".into());
            }
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(clone_distinct_control_page
                && fork_new_control_gen_on_first_tls_read
                && vfork_gateway_fenced_before_exec
                && vfork_post_exec_hybrid_allowed
                && vfork_parent_resumed)
            {
                return Err("fos-zl1b clone/fork/vfork control-page identity check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-zl1b\",\"case\":\"{case_id}\",\"clone_distinct_control_page\":true,\"fork_new_control_gen_on_first_tls_read\":true,\"vfork_gateway_fenced_before_exec\":true,\"vfork_post_exec_hybrid_allowed\":true,\"vfork_parent_resumed\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown rtm01 case `{other}`")),
    }
}

fn cmd_net02(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::netd_shards::{ArmOutcome, FlowTuple, NetdCluster, NetdError};
    let mut alloc = AllocBudget::unlimited();
    let rss_key = [0x42u8; 16];
    let tuple_a = FlowTuple {
        proto: 6,
        local_ip: [10, 0, 0, 1],
        local_port: 12000,
        remote_ip: [10, 0, 0, 2],
        remote_port: 80,
    };
    let tuple_b = FlowTuple {
        proto: 6,
        local_ip: [10, 0, 0, 1],
        local_port: 12001,
        remote_ip: [10, 0, 0, 3],
        remote_port: 443,
    };
    match case_id {
        "fos-cx6p-keyed-flow-ownership-and-retired-gen-refusal" => {
            let mut cl =
                NetdCluster::try_new(rss_key, 4, 8, &mut alloc).map_err(|e| format!("{e:?}"))?;
            cl.set_steering_enabled(false);
            let o1_a = cl.assign_flow_owner(tuple_a);
            let o1_b = cl.assign_flow_owner(tuple_b);
            cl.set_steering_enabled(true);
            let o2_a = cl.assign_flow_owner(tuple_a);
            let o2_b = cl.assign_flow_owner(tuple_b);
            let steering_parity_exact = o1_a == o2_a && o1_b == o2_b;
            let _new_gen = cl.stop_and_restart_shard(0).map_err(|e| format!("{e:?}"))?;
            let retired_gen_refused = cl.register_listener(0, 1, false, 8080, &mut alloc)
                == Err(NetdError::StaleControlGeneration);
            if !(steering_parity_exact && retired_gen_refused) {
                return Err("fos-cx6p flow ownership or retired control_gen failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-cx6p\",\"case\":\"{case_id}\",\"steering_parity_exact\":true,\"retired_gen_refused\":true}}"
            );
            Ok(())
        }
        "fos-737q-poll-to-interrupt-race-progress-and-single-delivery" => {
            let mut cl =
                NetdCluster::try_new(rss_key, 2, 8, &mut alloc).map_err(|e| format!("{e:?}"))?;
            // Final empty poll observes seq 0; completion arrives BEFORE arming!
            let (obs_seq, d0) = cl.poll_shard_rx(0).map_err(|e| format!("{e:?}"))?;
            let new_seq = cl
                .inject_rx_completion(0, 77, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let arm1 = cl
                .arm_shard_interrupt(0, obs_seq)
                .map_err(|e| format!("{e:?}"))?;
            let recheck_triggered = arm1
                == ArmOutcome::RecheckRequired {
                    pending_seq: new_seq,
                };
            let (obs2, d1) = cl.poll_shard_rx(0).map_err(|e| format!("{e:?}"))?;
            let (_, d2) = cl.poll_shard_rx(0).map_err(|e| format!("{e:?}"))?;
            let arm2 = cl
                .arm_shard_interrupt(0, obs2)
                .map_err(|e| format!("{e:?}"))?;
            cl.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(d0 == 0 && recheck_triggered && d1 == 1 && d2 == 0 && arm2 == ArmOutcome::Armed) {
                return Err("fos-737q sequenced poll/arm race check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-737q\",\"case\":\"{case_id}\",\"recheck_triggered\":true,\"delivered_once\":true,\"armed_after_drain\":true}}"
            );
            Ok(())
        }
        "fos-f25y-snat-spillover-reply-and-icmp-routed-once" => {
            // Only 2 local ports per shard -> 3rd outbound allocation from shard 0 MUST spill to shard 1!
            let mut cl =
                NetdCluster::try_new(rss_key, 2, 2, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let _ = cl
                .allocate_snat_binding(0, tuple_a, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = cl
                .allocate_snat_binding(0, tuple_b, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let spilled = cl
                .allocate_snat_binding(
                    0,
                    FlowTuple {
                        local_port: 12002,
                        ..tuple_a
                    },
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let spilled_to_peer_shard = spilled.origin_shard == 0 && spilled.owner_shard == 1;
            let r_owner = cl
                .route_snat_ingress(spilled.nat_port, false)
                .map_err(|e| format!("{e:?}"))?;
            let i_owner = cl
                .route_snat_ingress(spilled.nat_port, true)
                .map_err(|e| format!("{e:?}"))?;
            let b = cl
                .snat_binding(spilled.binding_id)
                .ok_or("missing binding")?;
            if !(spilled_to_peer_shard
                && r_owner == 1
                && i_owner == 1
                && b.reply_deliveries == 1
                && b.icmp_deliveries == 1)
            {
                return Err("fos-f25y SNAT spillover routing check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-f25y\",\"case\":\"{case_id}\",\"spilled_to_peer_shard\":true,\"reply_routed_once\":true,\"icmp_routed_once\":true}}"
            );
            Ok(())
        }
        "fos-4zuy-isolated-shard-restart-preserves-healthy-shard" => {
            let mut cl =
                NetdCluster::try_new(rss_key, 2, 8, &mut alloc).map_err(|e| format!("{e:?}"))?;
            let l_tcp = cl
                .register_listener(0, 1, false, 80, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let l_udp = cl
                .register_listener(0, 1, true, 5353, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s0 = cl
                .open_stream(0, 1, tuple_a, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s1 = cl
                .open_stream(1, 1, tuple_b, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            cl.append_stream_bytes(s0, b"PART1")
                .map_err(|e| format!("{e:?}"))?;
            cl.append_stream_bytes(s1, b"HEALTHY-")
                .map_err(|e| format!("{e:?}"))?;
            // Restart ONLY shard 0 mid-transfer!
            let new_g = cl.stop_and_restart_shard(0).map_err(|e| format!("{e:?}"))?;
            let restarted_stream_reset =
                cl.append_stream_bytes(s0, b"FAIL") == Err(NetdError::StreamReset);
            cl.append_stream_bytes(s1, b"EXACT!")
                .map_err(|e| format!("{e:?}"))?;
            let st1 = cl.stream(s1).ok_or("missing s1")?;
            let healthy_shard_byte_exact =
                !st1.reset && &st1.bytes[..st1.bytes_len] == b"HEALTHY-EXACT!";
            let listeners_recreated = cl
                .listener(l_tcp)
                .is_some_and(|l| l.active_gen == new_g && l.recreate_count == 1)
                && cl
                    .listener(l_udp)
                    .is_some_and(|l| l.active_gen == new_g && l.recreate_count == 1);
            if !(restarted_stream_reset && listeners_recreated && healthy_shard_byte_exact) {
                return Err("fos-4zuy isolated shard restart check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-4zuy\",\"case\":\"{case_id}\",\"restarted_stream_reset\":true,\"listeners_recreated\":true,\"healthy_shard_byte_exact\":true}}"
            );
            Ok(())
        }
        "fos-q4e0-time-wait-persists-across-restart-until-deadline" => {
            let mut cl =
                NetdCluster::try_new(rss_key, 2, 8, &mut alloc).map_err(|e| format!("{e:?}"))?;
            cl.enter_time_wait(tuple_a, 60_000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let new_g = cl.stop_and_restart_shard(0).map_err(|e| format!("{e:?}"))?;
            let refused_before_deadline = cl.open_stream(0, new_g, tuple_a, 59_999, &mut alloc)
                == Err(NetdError::TimeWaitExcluded { expires_ms: 60_000 });
            let allowed_after_deadline = cl
                .open_stream(0, new_g, tuple_a, 60_000, &mut alloc)
                .is_ok();
            if !(refused_before_deadline && allowed_after_deadline) {
                return Err("fos-q4e0 TIME-WAIT restart persistence check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-q4e0\",\"case\":\"{case_id}\",\"refused_before_deadline\":true,\"allowed_after_deadline\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown net02 case `{other}`")),
    }
}

fn cmd_net03(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::socket_obj::{
        PeerObserver, RegionNetLifecycle, SOCK_RIGHT_RECV, SOCK_RIGHT_SEND, SocketAddr,
        SocketError, SocketKind, SocketRuntime, WaitTerminal,
    };
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-8g0g-unlisted-datagram-refused-zero-peer-packets" => {
            let mut rt = SocketRuntime::new();
            let mut obs = PeerObserver::new();
            rt.register_region(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let allowed = SocketAddr {
                ip: [10, 0, 0, 2],
                port: 9000,
            };
            let unlisted = SocketAddr {
                ip: [10, 0, 0, 99],
                port: 9000,
            };
            let s = rt
                .create_socket(
                    1,
                    SocketKind::Datagram,
                    SOCK_RIGHT_SEND,
                    &[allowed],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let unlisted_refused = rt
                .send_datagram_to(s, unlisted, b"DROP_ME", &mut obs, &mut alloc)
                == Err(SocketError::DestinationNotAuthorized);
            let peer_packets_before_allow = obs.packets().len();
            let sent = rt
                .send_datagram_to(s, allowed, b"ALLOW_OK", &mut obs, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let listed_delivered =
                sent == 8 && obs.packets().len() == 1 && obs.packets()[0].dst == allowed;
            if !(unlisted_refused && peer_packets_before_allow == 0 && listed_delivered) {
                return Err("fos-8g0g unconnected datagram allowlist failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-8g0g\",\"case\":\"{case_id}\",\"unlisted_refused\":true,\"peer_packets_before_allow\":0,\"listed_delivered\":true}}"
            );
            Ok(())
        }
        "fos-j6mu-region-close-retains-dma-pin-until-retirement" => {
            let mut rt = SocketRuntime::new();
            rt.register_region(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s = rt
                .create_socket(
                    1,
                    SocketKind::StreamNativePeer {
                        remote: SocketAddr {
                            ip: [10, 0, 0, 5],
                            port: 443,
                        },
                    },
                    SOCK_RIGHT_SEND,
                    &[],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let dma = rt
                .begin_pinned_dma_send(s, SCENARIO_DMA_BYTES, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Overflowing DMA byte counter must fail closed without polluting dma_pins or counts.
            if rt.begin_pinned_dma_send(s, u64::MAX, &mut alloc) != Err(SocketError::InvalidDma) {
                return Err("fos-j6mu overflowing pinned DMA byte_len was not rejected".into());
            }
            let st1 = rt.close_region(1).map_err(|e| format!("{e:?}"))?;
            let r1 = rt.region(1).map_err(|e| format!("{e:?}"))?;
            let draining_while_pinned = st1 == RegionNetLifecycle::DrainingDmaPinned;
            let pin_retained_after_close =
                r1.pinned_dma_count == 1 && r1.pinned_dma_bytes == SCENARIO_DMA_BYTES;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let st2 = rt.retire_dma_transfer(dma).map_err(|e| format!("{e:?}"))?;
            let r2 = rt.region(1).map_err(|e| format!("{e:?}"))?;
            let closed_after_retire = st2 == RegionNetLifecycle::Closed
                && r2.pinned_dma_count == 0
                && r2.settled_tx_bytes == SCENARIO_DMA_BYTES;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(draining_while_pinned && pin_retained_after_close && closed_after_retire) {
                return Err("fos-j6mu DMA pin supervision check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-j6mu\",\"case\":\"{case_id}\",\"draining_while_pinned\":true,\"pin_retained_after_close\":true,\"closed_after_retire\":true}}"
            );
            Ok(())
        }
        "fos-kvub-loopback-and-native-peer-partial-and-settled-charges" => {
            let mut rt = SocketRuntime::new();
            let mut obs = PeerObserver::new();
            rt.register_region(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_region(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (sa, sb) = rt
                .create_loopback_pair(1, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Send 40 bytes into 32-byte loopback queue -> partial count 32!
            let big = [0xABu8; 40];
            let sent1 = rt
                .send_stream(sa, &big, &mut obs, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut rx_part = [0u8; 16];
            let r1 = rt
                .recv_stream(sb, &mut rx_part)
                .map_err(|e| format!("{e:?}"))?;
            let sent2 = rt
                .send_stream(sa, &big[sent1..], &mut obs, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut rx_rest = [0u8; 32];
            let r2 = rt
                .recv_stream(sb, &mut rx_rest)
                .map_err(|e| format!("{e:?}"))?;
            let loopback_exact =
                r1 == 16 && r2 == 24 && rx_part == [0xAB; 16] && rx_rest[..24] == [0xAB; 24];
            let partial_count_observed = sent1 == 32 && sent2 == 8;

            // Native peer socket exchange!
            let sn = rt
                .create_socket(
                    1,
                    SocketKind::StreamNativePeer {
                        remote: SocketAddr {
                            ip: [10, 0, 0, 9],
                            port: 8080,
                        },
                    },
                    SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
                    &[],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let ntx = rt
                .send_stream(sn, b"NATIVE_TX", &mut obs, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = rt
                .deliver_native_rx(sn, b"NATIVE_RX")
                .map_err(|e| format!("{e:?}"))?;
            let mut nbuf = [0u8; 16];
            let nrx = rt
                .recv_stream(sn, &mut nbuf)
                .map_err(|e| format!("{e:?}"))?;
            let native_peer_exact = ntx == 9
                && nrx == 9
                && &nbuf[..9] == b"NATIVE_RX"
                && obs.packets().len() == 1
                && &obs.packets()[0].data[..9] == b"NATIVE_TX";
            let reg1 = rt.region(1).map_err(|e| format!("{e:?}"))?;
            let reg2 = rt.region(2).map_err(|e| format!("{e:?}"))?;
            let charges_settled = reg1.settled_tx_bytes == 49
                && reg1.settled_rx_bytes == 9
                && reg2.settled_rx_bytes == 40;
            if !(loopback_exact && partial_count_observed && native_peer_exact && charges_settled) {
                return Err("fos-kvub loopback/native peer transfer check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-kvub\",\"case\":\"{case_id}\",\"loopback_exact\":true,\"partial_count_observed\":true,\"native_peer_exact\":true,\"charges_settled\":true}}"
            );
            Ok(())
        }
        "fos-ztb4-cancel-vs-arrival-single-terminal-no-dangling-waiter" => {
            let mut rt = SocketRuntime::new();
            rt.register_region(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s = rt
                .create_socket(
                    1,
                    SocketKind::StreamNativePeer {
                        remote: SocketAddr {
                            ip: [10, 0, 0, 9],
                            port: 7000,
                        },
                    },
                    SOCK_RIGHT_RECV,
                    &[],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Ordering 1: data arrives BEFORE cancel -> cancel preserves AcceptedBytes(6)!
            let w1 = rt
                .register_recv_waiter(s, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = rt
                .deliver_native_rx(s, b"ARRIVE")
                .map_err(|e| format!("{e:?}"))?;
            let t1 = rt.cancel_waiter(w1).map_err(|e| format!("{e:?}"))?;
            // Ordering 2: cancel BEFORE data arrives -> waiter resolves Cancelled, subsequent data does NOT overwrite it!
            let w2 = rt
                .register_recv_waiter(s, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let t2 = rt.cancel_waiter(w2).map_err(|e| format!("{e:?}"))?;
            let _ = rt
                .deliver_native_rx(s, b"LATE")
                .map_err(|e| format!("{e:?}"))?;
            let t2_after = rt.waiter_terminal(w2).map_err(|e| format!("{e:?}"))?;
            let active = rt.active_waiter_count();
            if !(t1 == WaitTerminal::AcceptedBytes(6)
                && t2 == WaitTerminal::Cancelled
                && t2_after == WaitTerminal::Cancelled
                && active == 0)
            {
                return Err("fos-ztb4 cancel vs arrival race failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ztb4\",\"case\":\"{case_id}\",\"data_first_preserved_bytes\":true,\"cancel_first_cancelled\":true,\"active_waiters_after\":0}}"
            );
            Ok(())
        }
        other => Err(format!("unknown net03 case `{other}`")),
    }
}

fn cmd_sto04(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::fs_proto::{
        FsProtoError, FsProtoMount, MutationKind, SlotState, StagingRef,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut m = FsProtoMount::try_new(1, 8, &mut alloc).map_err(|e| format!("{e:?}"))?;
    match case_id {
        "fos-9zk6-recycled-staging-slot-rejects-predecessor-prepared" => {
            // Round 1: reserve slot 0 (slot_gen 1), prepare & abort, then recycle -> slot_gen 2!
            let g1 = m.reserve_slot(0, 100, 0).map_err(|e| format!("{e:?}"))?;
            let old_ref = StagingRef::freeze(
                1,
                1,
                0,
                g1,
                100,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0xAA01,
                    inode_id: 10,
                },
                0x1111,
                0,
                0xC001,
            );
            m.abort_cas(0, g1, 100).map_err(|e| format!("{e:?}"))?;
            let g2 = m.recycle_slot(0).map_err(|e| format!("{e:?}"))?;
            let g2_res = m.reserve_slot(0, 200, 0).map_err(|e| format!("{e:?}"))?;
            if g2 != g2_res || g2 <= g1 {
                return Err("slot_gen did not advance on recycle".into());
            }
            // Deliver predecessor's Prepared(old_ref) -> MUST reject without settling req 200!
            let predecessor = m.submit_prepared(old_ref);
            let stale_rejected = predecessor == Err(FsProtoError::StaleSlotGeneration);
            let active_unsettled = matches!(
                m.slot(0).map(|s| s.state),
                Some(SlotState::Pending {
                    request_id: 200,
                    staged: None,
                    ..
                })
            );
            // Current req 200 prepares and commits cleanly!
            let cur_ref = StagingRef::freeze(
                1,
                1,
                0,
                g2,
                200,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0xBB02,
                    inode_id: 20,
                },
                0x2222,
                0,
                0xC002,
            );
            m.submit_prepared(cur_ref).map_err(|e| format!("{e:?}"))?;
            let (lsn, reply) = m
                .commit_cas(0, g2, 200, 0x2222, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            m.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(stale_rejected && active_unsettled && lsn == 1 && reply == 0) {
                return Err("fos-9zk6 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9zk6\",\"case\":\"{case_id}\",\"stale_prepared_rejected\":{stale_rejected},\"active_unsettled\":{active_unsettled},\"current_committed\":{},\"predecessor\":\"{:?}\",\"lsn\":{lsn},\"reply\":{reply}}}",
                lsn == 1 && reply == 0,
                predecessor.unwrap_err()
            );
            Ok(())
        }
        "fos-l2xr-frozen-delta-invalidation-mutation-refused" => {
            let g1 = m.reserve_slot(0, 300, 0).map_err(|e| format!("{e:?}"))?;
            let sref = StagingRef::freeze(
                1,
                1,
                0,
                g1,
                300,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0xCC03,
                    inode_id: 30,
                },
                0x3333,
                0,
                0xC003,
            );
            m.submit_prepared(sref).map_err(|e| format!("{e:?}"))?;
            let ns_before = m.namespace_version();
            let alter_refused = m.attempt_alter_frozen_invalidation(0, g1, 0x9999)
                == Err(FsProtoError::FrozenDeltaMutated);
            // Also submitting a tampered StagingRef or committing with mismatched invalidation digest MUST fail!
            let mut tampered = sref;
            tampered.invalidation_digest = 0x9999;
            let tampered_submit =
                m.submit_prepared(tampered) == Err(FsProtoError::FrozenDeltaMutated);
            let tampered_commit = m.commit_cas(0, g1, 300, 0x9999, &mut alloc)
                == Err(FsProtoError::FrozenDeltaMutated);
            let notifs = m.notifications().len();
            m.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(alter_refused
                && tampered_submit
                && tampered_commit
                && notifs == 0
                && m.namespace_version() == ns_before
                && m.committed_lsn() == 0)
            {
                return Err("fos-l2xr invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-l2xr\",\"case\":\"{case_id}\",\"alter_refused\":true,\"tampered_commit_refused\":true,\"notifications_after\":0}}"
            );
            Ok(())
        }
        "fos-az9f-rename-paused-around-commit-cas-forced-close" => {
            m.seed_namespace_entry(0x1001, 50, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Branch A: Rename paused BEFORE commit CAS; forced close aborts -> zero LSN, resume refused!
            let ga = m.reserve_slot(0, 401, 0).map_err(|e| format!("{e:?}"))?;
            let ref_a = StagingRef::freeze(
                1,
                1,
                0,
                ga,
                401,
                m.namespace_version(),
                MutationKind::Rename {
                    old_name_hash: 0x1001,
                    new_name_hash: 0x2002,
                    inode_id: 50,
                },
                0x4441,
                0,
                0xC401,
            );
            m.submit_prepared(ref_a).map_err(|e| format!("{e:?}"))?;
            m.abort_cas(0, ga, 401).map_err(|e| format!("{e:?}"))?;
            let late_commit_refused =
                m.commit_cas(0, ga, 401, 0x4441, &mut alloc) == Err(FsProtoError::AlreadyAborted);
            let zero_lsn_on_abort = m.committed_lsn() == 0 && m.notifications().is_empty();

            // Branch B: Rename paused AFTER commit CAS wins; forced close arrives -> cannot abort, single apply!
            let gb = m.reserve_slot(1, 402, 0).map_err(|e| format!("{e:?}"))?;
            let ref_b = StagingRef::freeze(
                1,
                1,
                1,
                gb,
                402,
                m.namespace_version(),
                MutationKind::Rename {
                    old_name_hash: 0x1001,
                    new_name_hash: 0x2002,
                    inode_id: 50,
                },
                0x4442,
                0,
                0xC402,
            );
            m.submit_prepared(ref_b).map_err(|e| format!("{e:?}"))?;
            let (lsn_b, _) = m
                .commit_cas(1, gb, 402, 0x4442, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let abort_after_commit_refused =
                m.abort_cas(1, gb, 402) == Err(FsProtoError::AlreadyCommitted);
            let dup_commit_refused =
                m.commit_cas(1, gb, 402, 0x4442, &mut alloc) == Err(FsProtoError::AlreadyCommitted);
            let applied = m
                .deliver_shard_verdict(0, lsn_b, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let dup_apply_refused =
                m.deliver_shard_verdict(0, lsn_b, &mut alloc) == Err(FsProtoError::AlreadyApplied);
            m.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(late_commit_refused
                && zero_lsn_on_abort
                && lsn_b == 1
                && abort_after_commit_refused
                && dup_commit_refused
                && applied == 1
                && dup_apply_refused
                && m.applied_lookup(0x1001).is_none()
                && m.applied_lookup(0x2002) == Some(50))
            {
                return Err("fos-az9f invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-az9f\",\"case\":\"{case_id}\",\"before_cas_aborted_zero_lsn\":{zero_lsn_on_abort},\"after_cas_committed_once\":{},\"late_mutation_refused\":{late_commit_refused},\"lsn\":{lsn_b},\"applied\":{applied},\"duplicate_refused\":{dup_apply_refused}}}",
                lsn_b == 1 && applied == 1 && abort_after_commit_refused && dup_commit_refused
            );
            Ok(())
        }
        "fos-vac5-out-of-order-shard-verdicts-hold-apply-and-sync" => {
            // Commit LSN 1 on shard 0 and LSN 2 on shard 1!
            let g0 = m.reserve_slot(0, 501, 0).map_err(|e| format!("{e:?}"))?;
            let r0 = StagingRef::freeze(
                1,
                1,
                0,
                g0,
                501,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0x5001,
                    inode_id: 51,
                },
                0x5551,
                0,
                0xC501,
            );
            m.submit_prepared(r0).map_err(|e| format!("{e:?}"))?;
            let (lsn1, _) = m
                .commit_cas(0, g0, 501, 0x5551, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let g1 = m.reserve_slot(1, 502, 1).map_err(|e| format!("{e:?}"))?;
            let r1 = StagingRef::freeze(
                1,
                1,
                1,
                g1,
                502,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0x5002,
                    inode_id: 52,
                },
                0x5552,
                0,
                0xC502,
            );
            m.submit_prepared(r1).map_err(|e| format!("{e:?}"))?;
            let (lsn2, _) = m
                .commit_cas(1, g1, 502, 0x5552, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Deliver n+1 (lsn2 on shard 1) BEFORE n (lsn1 on shard 0)!
            let applied_after_ooo = m
                .deliver_shard_verdict(1, lsn2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let gap_held_apply = applied_after_ooo == 0 && m.applied_lookup(0x5002).is_none();
            let gap_blocked_sync =
                m.sync_through(lsn2) == Err(FsProtoError::GapBlocksSync) && m.durable_lsn() == 0;

            // Now deliver n (lsn1 on shard 0) -> drains BOTH 1 and 2 contiguously, each exactly once!
            let applied_after_fill = m
                .deliver_shard_verdict(0, lsn1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let durable = m.sync_through(lsn2).map_err(|e| format!("{e:?}"))?;
            let dup_refused =
                m.deliver_shard_verdict(1, lsn2, &mut alloc) == Err(FsProtoError::AlreadyApplied);
            m.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(lsn1 == 1
                && lsn2 == 2
                && gap_held_apply
                && gap_blocked_sync
                && applied_after_fill == 2
                && durable == 2
                && dup_refused
                && m.applied_lookup(0x5001) == Some(51)
                && m.applied_lookup(0x5002) == Some(52))
            {
                return Err("fos-vac5 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-vac5\",\"case\":\"{case_id}\",\"gap_held_apply\":true,\"gap_blocked_sync\":true,\"contiguous_applied_once\":true,\"duplicate_verdict_refused\":true}}"
            );
            Ok(())
        }
        "fos-j88i-delayed-create-lookup-miss-blocks-stale-negative" => {
            let g0 = m.reserve_slot(0, 601, 0).map_err(|e| format!("{e:?}"))?;
            let r0 = StagingRef::freeze(
                1,
                1,
                0,
                g0,
                601,
                m.namespace_version(),
                MutationKind::Create {
                    name_hash: 0x6001,
                    inode_id: 61,
                },
                0x6661,
                0,
                0xC601,
            );
            m.submit_prepared(r0).map_err(|e| format!("{e:?}"))?;
            let (lsn, _) = m
                .commit_cas(0, g0, 601, 0x6661, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Apply is delayed (`applied_lsn == 0 < lsn == 1`): lookup miss at min_visible_lsn=1 MUST park
            // and install ZERO negative cache entries!
            let parked =
                m.lookup_miss(0x6001, lsn, &mut alloc) == Err(FsProtoError::WaitVisibleLsn(lsn));
            let neg_empty = m.negative_cache().is_empty();
            // Once create applies, lookup miss resolves the positive inode!
            m.deliver_shard_verdict(0, lsn, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let found = m
                .lookup_miss(0x6001, lsn, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Regression: negative-cached name created via MetaBatchAtomic MUST be evicted on
            // commit + apply so verify_invariants never observes a stale negative cache entry!
            if m.lookup_miss(0x7777, lsn, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .is_some()
                || m.negative_cache().len() != 1
            {
                return Err("expected negative cache entry for 0x7777".into());
            }
            let g1 = m.reserve_slot(1, 602, 0).map_err(|e| format!("{e:?}"))?;
            let r1 = StagingRef::freeze(
                1,
                1,
                1,
                g1,
                602,
                m.namespace_version(),
                MutationKind::MetaBatchAtomic {
                    ops_count: 2,
                    root_hash: 0x7777,
                },
                0x6662,
                0,
                0xC602,
            );
            m.submit_prepared(r1).map_err(|e| format!("{e:?}"))?;
            let (lsn2, _) = m
                .commit_cas(1, g1, 602, 0x6662, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            m.deliver_shard_verdict(0, lsn2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if !m.negative_cache().is_empty() {
                return Err("MetaBatchAtomic did not evict stale negative cache entry".into());
            }
            m.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(parked && neg_empty && found == Some(61) && m.negative_cache().is_empty()) {
                return Err("fos-j88i invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-j88i\",\"case\":\"{case_id}\",\"miss_parked_at_lsn\":true,\"negative_cache_entries\":0,\"positive_after_apply\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sto04 case `{other}`")),
    }
}

fn cmd_sto06(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::memfs_pipe::{
        MemfsError, MemfsRuntime, MountBacking, PseudoDeviceKind,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MemfsRuntime::new();
    match case_id {
        "fos-9tcu-pipe-and-anon-file-budget-limit-and-reconcile" => {
            rt.create_region(1, 128, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Pipe uses 64 bytes of region's 128-byte limit; anon file fills remaining 64 bytes!
            let pipe = rt
                .create_pipe(1, 64, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let file = rt
                .create_anon_file(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.write_mem_file(file, &[0xAB; 64], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Any unfunded growth beyond 128 bytes MUST fail closed!
            let file_over =
                rt.write_mem_file(file, &[1u8], &mut alloc) == Err(MemfsError::BudgetExhausted);
            let pipe_over = rt.create_pipe(1, 16, &mut alloc) == Err(MemfsError::BudgetExhausted);
            // Fill pipe to 64 bytes, refuse 65th byte, close producer, reader still drains all 64 bytes!
            rt.pipe_write(pipe, &[0xCD; 64])
                .map_err(|e| format!("{e:?}"))?;
            let pipe_full = rt.pipe_write(pipe, &[1u8]) == Err(MemfsError::PipeFull);
            rt.close_pipe_writer(pipe).map_err(|e| format!("{e:?}"))?;
            let mut buf = [0u8; 64];
            let n = rt.pipe_read(pipe, &mut buf).map_err(|e| format!("{e:?}"))?;
            let eof = rt.pipe_read(pipe, &mut buf).map_err(|e| format!("{e:?}"))?;
            // Final close of pipe reader and anon file reconciles ALL charges back to exact 0!
            rt.close_pipe_reader(pipe).map_err(|e| format!("{e:?}"))?;
            rt.close_mem_file(file).map_err(|e| format!("{e:?}"))?;
            let used_after = rt.region_budget(1).ok_or("region 1")?.used_bytes;
            rt.close_region(1).map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(file_over
                && pipe_over
                && pipe_full
                && n == 64
                && buf.iter().all(|&b| b == 0xCD)
                && eof == 0
                && used_after == 0)
            {
                return Err("fos-9tcu invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-9tcu\",\"case\":\"{case_id}\",\"unfunded_growth_refused\":true,\"pipe_drained_after_producer_exit\":true,\"reconciled_used_bytes\":0}}"
            );
            Ok(())
        }
        "fos-jxpz-persistent-devnode-refused-and-memdev-target-lifetime" => {
            rt.create_mount(1, MountBacking::Persistent, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.create_mount(2, MountBacking::MemoryDev, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tgt = rt
                .register_pseudo_target(PseudoDeviceKind::Random, 0xCAFE_BABE, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Persistent mount unconditionally refuses BOTH mknod and open!
            let mknod_refused = rt.mknod_device(1, 0xDE01, tgt, true, &mut alloc)
                == Err(MemfsError::DeviceNodeDeniedOnPersistentMount);
            let open_refused = rt.open_device_node(1, 0xDE01, &mut alloc)
                == Err(MemfsError::DeviceNodeDeniedOnPersistentMount);
            // Unauthorized memory dev node creation refused; authorized succeeds!
            let unauth_refused = rt.mknod_device(2, 0xDE02, tgt, false, &mut alloc)
                == Err(MemfsError::UnauthorizedDeviceTarget);
            rt.mknod_device(2, 0xDE02, tgt, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let h = rt
                .open_device_node(2, 0xDE02, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Unlink directory entry while handle is open -> target MUST remain alive and readable!
            rt.unlink_device_node(2, 0xDE02)
                .map_err(|e| format!("{e:?}"))?;
            let alive_after_unlink = rt.target(tgt).is_some_and(|t| t.alive && t.refcount == 1);
            let mut rnd = [0u8; 16];
            let n = rt.device_read(h, &mut rnd).map_err(|e| format!("{e:?}"))?;
            // Close final open handle -> target refcount drops to 0 and is reclaimed!
            rt.close_device_handle(h).map_err(|e| format!("{e:?}"))?;
            let reclaimed = rt.target(tgt).is_some_and(|t| !t.alive && t.refcount == 0);
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(mknod_refused
                && open_refused
                && unauth_refused
                && alive_after_unlink
                && n == 16
                && rnd.iter().any(|&b| b != 0)
                && reclaimed)
            {
                return Err("fos-jxpz invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-jxpz\",\"case\":\"{case_id}\",\"persistent_mknod_refused\":true,\"persistent_open_refused\":true,\"alive_after_unlink\":true,\"reclaimed_on_final_close\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown sto06 case `{other}`")),
    }
}

fn cmd_drv01(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::drv_framework::{
        DmaDir, DriverFramework, DriverSession, DrvError, SlotOwner,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut fw = DriverFramework::new();
    match case_id {
        "fos-1xv3-refuse-partial-isolation-or-reset-group-grant" => {
            // Funcs 1 & 2 share reset_domain=10; Funcs 3 & 4 share non-ACS peer_group=20; Func 5 isolated; Func 6 unclaimed!
            fw.discover_function(1, 0x0100, 10, 1, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.discover_function(2, 0x0101, 10, 2, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.discover_function(3, 0x0200, 30, 20, false, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.discover_function(4, 0x0201, 31, 20, false, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.discover_function(5, 0x0300, 40, 40, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.discover_function(6, 0x0400, 50, 50, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg = fw.topology_gen();
            let partial_reset =
                fw.admit_isolation_group(&[1], tg) == Err(DrvError::InseparableIsolationGroup);
            let partial_peer =
                fw.admit_isolation_group(&[3], tg) == Err(DrvError::InseparableIsolationGroup);
            let dom_12 = fw
                .admit_isolation_group(&[1, 2], tg)
                .map_err(|e| format!("{e:?}"))?;
            let dom_5 = fw
                .admit_isolation_group(&[5], tg)
                .map_err(|e| format!("{e:?}"))?;
            let unclaimed_off = fw
                .function(6)
                .is_some_and(|f| !f.matched && !f.bus_mastering && f.domain_id.is_none());
            // Typestate lifecycle check: Discovered -> Bound -> Configured -> Running -> Quiescing -> Released!
            let sess = DriverSession::discover(5, tg)
                .bind(1)
                .configure()
                .start()
                .quiesce()
                .release();
            let _ = sess.device_id;
            fw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(partial_reset && partial_peer && dom_12 != dom_5 && unclaimed_off) {
                return Err("fos-1xv3 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-1xv3\",\"case\":\"{case_id}\",\"partial_reset_refused\":true,\"partial_peer_refused\":true,\"whole_group_admitted\":true,\"unclaimed_bus_master_off\":true}}"
            );
            Ok(())
        }
        "fos-xkel-trap-doorbell-beside-protected-register-large-granule" => {
            fw.discover_function(1, 0x0100, 1, 1, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg = fw.topology_gen();
            fw.admit_isolation_group(&[1], tg)
                .map_err(|e| format!("{e:?}"))?;
            // Protected MSI-X at offset 0x0000..0x1000, doorbell at offset 0x2000 (width 4) ->
            // On a 16 KiB (16384) granule, BOTH fall in page 0x0000..0x4000!
            let grant = fw
                .issue_register_grant(
                    1,
                    0xFE00_0000,
                    0x8000,
                    0x0000,
                    SCENARIO_MSIX_REG_LEN,
                    0x2000,
                    4,
                    PAGE_SIZE_16K,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let direct_refused =
                fw.request_direct_mmio_map(1) == Err(DrvError::SubpageProtectedAlias);
            fw.mediated_mmio_write(1, 0x2000, 4, 0x1234)
                .map_err(|e| format!("{e:?}"))?;
            let prot_trapped = fw.mediated_mmio_write(1, 0x0000, 4, 0xDEAD)
                == Err(DrvError::ProtectedRegisterTrapped);
            let bad_width = fw.mediated_mmio_write(1, 0x2000, 8, 0x5678)
                == Err(DrvError::ProtectedRegisterTrapped);
            fw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(!grant.direct_mmio_allowed && direct_refused && prot_trapped && bad_width) {
                return Err("fos-xkel invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-xkel\",\"case\":\"{case_id}\",\"direct_mmio_refused_16k\":true,\"mediated_doorbell_ok\":true,\"protected_offset_trapped\":true}}"
            );
            Ok(())
        }
        "fos-98e5-noncoherent-bidirectional-dma-sentinels-and-ownership" => {
            fw.discover_function(1, 0x0100, 1, 1, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg = fw.topology_gen();
            fw.admit_isolation_group(&[1], tg)
                .map_err(|e| format!("{e:?}"))?;
            fw.alloc_dma_slot(1, 1, 0x100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Sharing the same cache line with a second independent slot MUST fail!
            let shared_refused = fw.alloc_dma_slot(2, 1, 0x100, &mut alloc)
                == Err(DrvError::CacheLineSharedViolation);

            // Direction 1 (ToDevice): CPU writes sentinel A -> main_ram still stale [0;8] before sync!
            let sent_a = *b"TX_SENT1";
            fw.cpu_write_slot(1, 1, sent_a)
                .map_err(|e| format!("{e:?}"))?;
            let stale_before_sync =
                fw.device_peek_main_ram(1).map_err(|e| format!("{e:?}"))? == [0u8; 8];
            fw.sync_for_device(1, 1, DmaDir::ToDevice)
                .map_err(|e| format!("{e:?}"))?;
            // Competing CPU write while Device owns slot MUST fail!
            let cpu_blocked =
                fw.cpu_write_slot(1, 1, [0xFF; 8]) == Err(DrvError::SlotOwnershipViolation);
            let dev_saw = fw
                .device_dma_transfer(1, 1, None)
                .map_err(|e| format!("{e:?}"))?;
            fw.sync_for_cpu(1, 1).map_err(|e| format!("{e:?}"))?;

            // Direction 2 (FromDevice): Device writes sentinel B -> CPU blocked before sync_for_cpu, sees B after!
            let sent_b = *b"RX_SENT2";
            fw.sync_for_device(1, 1, DmaDir::FromDevice)
                .map_err(|e| format!("{e:?}"))?;
            fw.device_dma_transfer(1, 1, Some(sent_b))
                .map_err(|e| format!("{e:?}"))?;
            let cpu_read_blocked = fw.cpu_read_slot(1, 1) == Err(DrvError::SlotOwnershipViolation);
            let cpu_saw = fw.sync_for_cpu(1, 1).map_err(|e| format!("{e:?}"))?;
            fw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(shared_refused
                && stale_before_sync
                && cpu_blocked
                && dev_saw == sent_a
                && cpu_read_blocked
                && cpu_saw == sent_b)
            {
                return Err("fos-98e5 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-98e5\",\"case\":\"{case_id}\",\"to_device_sentinel_synced\":true,\"from_device_sentinel_synced\":true,\"unsynced_stale_observed\":true,\"shared_cacheline_refused\":true}}"
            );
            Ok(())
        }
        "fos-rpkd-irq-between-recheck-and-arm-rejects-stale-arm" => {
            fw.discover_function(1, 0x0100, 1, 1, true, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg = fw.topology_gen();
            fw.admit_isolation_group(&[1], tg)
                .map_err(|e| format!("{e:?}"))?;
            fw.bind_irq(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s1 = fw
                .deliver_irq_edge(1, false)
                .map_err(|e| format!("{e:?}"))?;
            let cur1 = fw.consume_irq_cursor(1).map_err(|e| format!("{e:?}"))?;
            // Inject a new edge AFTER driver consumed cur1 and BEFORE interrupt_arm(cur1)!
            let s2 = fw.deliver_irq_edge(1, true).map_err(|e| format!("{e:?}"))?;
            let busy = fw.interrupt_arm(1, cur1) == Err(DrvError::IrqArmBusy { current_seq: s2 });
            let stayed_masked = fw.irq(1).is_some_and(|i| i.masked);
            // Re-drain cursor to s2 and arm -> succeeds cleanly!
            let cur2 = fw.consume_irq_cursor(1).map_err(|e| format!("{e:?}"))?;
            fw.interrupt_arm(1, cur2).map_err(|e| format!("{e:?}"))?;
            let unmasked = fw.irq(1).is_some_and(|i| !i.masked);
            // Negative control: unconditional arm mutant strands an unread edge!
            let _ = fw
                .deliver_irq_edge(1, false)
                .map_err(|e| format!("{e:?}"))?;
            let missed = fw
                .interrupt_arm_unconditional_mutant(1)
                .map_err(|e| format!("{e:?}"))?;
            fw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(s1 == 1 && s2 == 2 && busy && stayed_masked && unmasked && missed == 1) {
                return Err("fos-rpkd invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-rpkd\",\"case\":\"{case_id}\",\"stale_arm_busy_rejected\":true,\"redrain_then_arm_ok\":true,\"mutant_stranded_edge\":true}}"
            );
            Ok(())
        }
        "fos-zws7-delayed-retirement-restores-routing-only-after-trusted-reset" => {
            fw.discover_function(1, 0x0100, 1, 1, true, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg = fw.topology_gen();
            fw.admit_isolation_group(&[1], tg)
                .map_err(|e| format!("{e:?}"))?;
            fw.bind_irq(1, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.alloc_dma_slot(10, 1, 0x200, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.sync_for_device(10, 1, DmaDir::FromDevice)
                .map_err(|e| format!("{e:?}"))?;

            // Crash driver -> active DMA slot moves to Quarantined!
            let old_ep = fw
                .crash_and_quarantine(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let quarantined = matches!(
                fw.dma_slot(10).map(|s| s.owner),
                Some(SlotOwner::Quarantined { func_id: 1, epoch }) if epoch == old_ep
            );
            let untrusted_refused =
                fw.untrusted_driver_reset_ack(1) == Err(DrvError::UntrustedResetAck);
            let prem_reuse = fw.release_quarantined_slot(10) == Err(DrvError::RetirementNotProven);
            // Delayed retirement: ATC invalidation not complete yet -> refuses restoring routing!
            let partial_reset_refused = fw
                .trusted_reset_and_restore_routing(1, true, true, false, true, true, &mut alloc)
                == Err(DrvError::RetirementNotProven);
            // Complete trusted reset -> records RetirementProof, restores routing on epoch+1, allows slot release!
            let new_ep = fw
                .trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw.release_quarantined_slot(10)
                .map_err(|e| format!("{e:?}"))?;
            // Second crash exceeds max_restarts=1 -> leaves device reset and permanently Faulted!
            let _ = fw
                .crash_and_quarantine(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let limit_faulted = fw
                .trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc)
                == Err(DrvError::RestartLimitExceeded);
            fw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            // Regression: multi-function isolation group crash MUST quarantine sibling DMA + mask
            // sibling IRQ, deny direct MMIO/DMA while quarantined, and retire BOTH on trusted reset!
            let mut fw2 = DriverFramework::new();
            fw2.discover_function(10, 0x0200, 1, 7, true, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw2.discover_function(11, 0x0201, 1, 7, true, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tg2 = fw2.topology_gen();
            fw2.admit_isolation_group(&[10, 11], tg2)
                .map_err(|e| format!("{e:?}"))?;
            fw2.bind_irq(10, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw2.bind_irq(11, 11, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw2.interrupt_arm(11, 0).map_err(|e| format!("{e:?}"))?;
            fw2.alloc_dma_slot(21, 11, 0x400, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw2.sync_for_device(21, 11, DmaDir::ToDevice)
                .map_err(|e| format!("{e:?}"))?;
            let ep2 = fw2
                .crash_and_quarantine(10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sib_quarantined = matches!(
                fw2.dma_slot(21).map(|s| s.owner),
                Some(SlotOwner::Quarantined { func_id: 11, epoch }) if epoch == ep2
            );
            let sib_irq_masked = fw2.irq(11).is_some_and(|i| i.masked);
            let mmio_blocked =
                fw2.request_direct_mmio_map(11) == Err(DrvError::ProtectedRegisterTrapped);
            let dma_blocked =
                fw2.device_dma_transfer(21, 11, None) == Err(DrvError::SlotOwnershipViolation);
            let _ = fw2
                .trusted_reset_and_restore_routing(10, true, true, true, true, true, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            fw2.release_quarantined_slot(21)
                .map_err(|e| format!("{e:?}"))?;
            fw2.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(sib_quarantined && sib_irq_masked && mmio_blocked && dma_blocked) {
                return Err(
                    "multi-function isolation group crash/quarantine regression failed".into(),
                );
            }
            if !(quarantined
                && untrusted_refused
                && prem_reuse
                && partial_reset_refused
                && new_ep == old_ep + 1
                && fw.dma_slot(10).map(|s| s.owner) == Some(SlotOwner::Allocator)
                && limit_faulted)
            {
                return Err("fos-zws7 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-zws7\",\"case\":\"{case_id}\",\"premature_reuse_refused\":true,\"untrusted_ack_refused\":true,\"trusted_reset_restored_epoch\":true,\"restart_limit_faulted\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown drv01 case `{other}`")),
    }
}

fn cmd_sta03(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::atlas::{
        AtlasError, AtlasLogRecord, AtlasRecordKind, AtlasReplica, AtlasTransactor, CallerScope,
        SUPPORTED_SCHEMA_VERSION, StatementKind,
    };
    let mut alloc = AllocBudget::unlimited();
    let mk_upsert = |seq: u64,
                     row_id: u64,
                     zone_id: u32,
                     label_level: u8,
                     join_key: u64,
                     value: u64,
                     poison: bool| AtlasLogRecord {
        seq,
        schema_ver: SUPPORTED_SCHEMA_VERSION,
        kind: AtlasRecordKind::RowUpsert,
        optional_hint: false,
        row_id,
        zone_id,
        principal_id: zone_id,
        label_level,
        join_key,
        value,
        poison_predicate: poison,
    };
    match case_id {
        "fos-0n0w-mid-batch-crash-restart-matches-clean-replay-digest" => {
            use fos_nucleus_region::atlas::AtlasProjector;
            use fos_nucleus_region::witness::{
                DurabilityClass, WitnessError, WitnessKind, WitnessRecord, WitnessStore,
            };
            // In this bounded fixture only, an ordinary payload is the four
            // bytes (version, row, join key, value). The framing owns scope.
            let decode = |r: &WitnessRecord| {
                if r.kind != WitnessKind::Ordinary || r.payload_len != 4 {
                    return Err(AtlasError::InvalidConfig);
                }
                Ok(AtlasLogRecord {
                    seq: r.seq,
                    schema_ver: r.payload[0].into(),
                    kind: AtlasRecordKind::RowUpsert,
                    optional_hint: false,
                    row_id: r.payload[1].into(),
                    zone_id: r
                        .zone_id
                        .try_into()
                        .map_err(|_| AtlasError::InvalidConfig)?,
                    principal_id: r
                        .producer_principal
                        .try_into()
                        .map_err(|_| AtlasError::InvalidConfig)?,
                    label_level: r
                        .label_conf
                        .try_into()
                        .map_err(|_| AtlasError::InvalidConfig)?,
                    join_key: r.payload[2].into(),
                    value: r.payload[3].into(),
                    poison_predicate: false,
                })
            };
            let mut log = [
                mk_upsert(1, 10, 1, 1, 100, 50, false),
                mk_upsert(2, 11, 1, 1, 100, 60, false),
                mk_upsert(3, 12, 2, 1, 200, 70, false),
                mk_upsert(4, 10, 1, 1, 100, 55, false),
            ];
            for row in &mut log {
                row.principal_id = 42;
            }
            let append = |store: &mut WitnessStore, zone, data: [u8; 4]| {
                store
                    .append_framed(
                        42,
                        42,
                        zone,
                        1,
                        1,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        &data,
                        true,
                        &mut AllocBudget::unlimited(),
                    )
                    .map_err(|e| format!("{e:?}"))
            };
            let mut store = WitnessStore::new_for_stream(31, 42, 8, 2);
            let mut fork = WitnessStore::new_for_stream(31, 42, 8, 2);
            for (source, value) in [(&mut store, 60), (&mut fork, 61)] {
                append(source, 1, [1, 10, 100, 50])?;
                append(source, 1, [1, 11, 100, value])?;
                source
                    .publish_commit_slot(true)
                    .map_err(|e| format!("{e:?}"))?;
                source.acknowledge_sync(2).map_err(|e| format!("{e:?}"))?;
            }
            let mut projector = AtlasProjector::new(31, decode);
            let prior_seq = projector
                .advance(&store, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let prior_digest = projector.replica().canonical_digest();
            let prior_head = projector.witness_head();
            let fork_refused =
                projector.advance(&fork, None, &mut alloc) == Err(AtlasError::WitnessPrefixChanged);
            append(&mut store, 2, [1, 12, 200, 70])?;
            append(&mut store, 1, [1, 10, 100, 55])?;
            let unpublished_seq = projector
                .advance(&store, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            store
                .publish_commit_slot(true)
                .map_err(|e| format!("{e:?}"))?;
            store.acknowledge_sync(4).map_err(|e| format!("{e:?}"))?;
            let cut_err =
                projector.advance(&store, Some(1), &mut alloc) == Err(AtlasError::BatchAborted);
            let stopped_seq = projector.replica().applied_seq();
            let rolled_back = cut_err
                && stopped_seq == prior_seq
                && projector.witness_head() == prior_head
                && projector.replica().canonical_digest() == prior_digest;
            projector
                .replica()
                .verify_invariants()
                .map_err(|e| format!("{e:?}"))?;
            let committed_seq = projector
                .advance(&store, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let mut r_clean = AtlasReplica::new();
            let mut changed = AtlasReplica::new();
            let mut first_difference = 0;
            for record in log {
                let mut other = record;
                if record.seq == 3 {
                    other.principal_id += 1;
                }
                r_clean
                    .apply_batch_with_cut(&[record], None, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                changed
                    .apply_batch_with_cut(&[other], None, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                if first_difference == 0 && changed.canonical_digest() != r_clean.canonical_digest()
                {
                    first_difference = r_clean.applied_seq();
                }
            }
            projector
                .replica()
                .verify_invariants()
                .map_err(|e| format!("{e:?}"))?;
            r_clean.verify_invariants().map_err(|e| format!("{e:?}"))?;
            // Losing the projector is different from retrying its in-memory
            // transaction. Only recovered Witness feeds this empty copy.
            let recovered = store
                .recover_after_power_loss()
                .map_err(|e| format!("{e:?}"))?;
            let mut restarted = AtlasProjector::new(31, decode);
            let empty = |p: &AtlasProjector| {
                p.replica().applied_seq() == 0
                    && p.witness_head() == [0; 32]
                    && p.replica().canonical_digest() == AtlasReplica::new().canonical_digest()
            };
            let allocation_refused = restarted.advance(&store, None, &mut AllocBudget::fail_on(1))
                == Err(AtlasError::OutOfMemory)
                && empty(&restarted);
            let mut interrupted_rebuilds = 0;
            for step in 0..=log.len() {
                if restarted.advance(&store, Some(step), &mut alloc)
                    != Err(AtlasError::BatchAborted)
                    || !empty(&restarted)
                {
                    return Err(format!("fos-0n0w partial rebuild at step {step}"));
                }
                interrupted_rebuilds += 1;
            }
            let restart_seq = restarted
                .advance(&store, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let recovered_head_matches = recovered.has_mmr_root
                && recovered.recovered_seq == restart_seq
                && recovered.head_hash == restarted.witness_head()
                && recovered.head_hash == projector.witness_head();
            let query = |replica: &AtlasReplica, cut| {
                replica
                    .execute_scoped_query(
                        StatementKind::Select,
                        CallerScope {
                            allowed_zone: 1,
                            max_label: 1,
                            budget_rows: 2,
                        },
                        Some(100),
                        Some(cut),
                        &mut AllocBudget::unlimited(),
                    )
                    .map_err(|e| format!("{e:?}"))
            };
            let prior = query(restarted.replica(), prior_seq)?;
            let current = query(restarted.replica(), restart_seq)?;
            let (prior_sum, restart_sum) = (prior.value_sum, current.value_sum);
            let matches = projector.replica().canonical_digest() == r_clean.canonical_digest()
                && restarted.replica().canonical_digest() == r_clean.canonical_digest()
                && prior == query(projector.replica(), prior_seq)?
                && current == query(projector.replica(), committed_seq)?;
            store
                .inject_corrupt_record_hash(3)
                .map_err(|e| format!("{e:?}"))?;
            let damaged_seq = match projector.advance(&store, None, &mut alloc) {
                Err(AtlasError::Witness(WitnessError::IntegrityBrokenChain { seq })) => seq,
                _ => return Err("fos-0n0w missed damage in committed prefix".into()),
            };
            let kept = projector.replica().canonical_digest() == r_clean.canonical_digest();
            if !(prior_seq == 2
                && fork_refused
                && unpublished_seq == 2
                && rolled_back
                && committed_seq == 4
                && restart_seq == committed_seq
                && allocation_refused
                && recovered_head_matches
                && prior_sum == 110
                && restart_sum == 115
                && matches
                && first_difference == 3
                && damaged_seq == 3
                && kept)
            {
                return Err("fos-0n0w digest or rollback mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-0n0w\",\"case\":\"{case_id}\",\"prior_seq\":{prior_seq},\"unpublished_seq\":{unpublished_seq},\"stopped_seq\":{stopped_seq},\"committed_seq\":{committed_seq},\"rolled_back_on_cut\":{rolled_back},\"digest_matches_clean_replay\":{matches},\"first_difference\":{first_difference},\"fork_refused\":{fork_refused},\"damaged_seq\":{damaged_seq},\"kept_view\":{kept},\"restart_seq\":{restart_seq},\"interrupted_rebuilds\":{interrupted_rebuilds},\"allocation_refused\":{allocation_refused},\"recovered_head_matches\":{recovered_head_matches},\"prior_sum\":{prior_sum},\"restart_sum\":{restart_sum}}}"
            );
            Ok(())
        }
        "fos-75i1-stalled-projection-conflicting-batches-and-appender-takeover" => {
            // Projection stays stalled at seq 0 while transactor handles conflicting batches!
            let stalled_proj = AtlasReplica::new();
            let mut tx = AtlasTransactor::new(1);
            // Batch 1 commits durably at expected_owner_gen=1, but Sync reply is lost before local copy advances!
            let lost = tx.submit_conditional_batch(1, 1001, 0xAAAA, 1, 77, 111, true, &mut alloc)
                == Err(AtlasError::SyncReplyLost);
            // Appender 2 takes over, fencing Appender 1 and reconciling durable log -> owner_gen advances to 2!
            let gen_after_takeover = tx
                .takeover_appender(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let old_fenced = tx
                .submit_conditional_batch(1, 1003, 0xCCCC, 2, 77, 333, false, &mut alloc)
                == Err(AtlasError::FencedAppender);
            // Conflicting Batch 2 submitted with stale expected_owner_gen=1 MUST be rejected!
            let stale_rejected = tx
                .submit_conditional_batch(2, 1002, 0xBBBB, 1, 77, 222, false, &mut alloc)
                == Err(AtlasError::StaleOwnerGeneration);
            // Idempotent retry of Batch 1 recovers gen 2; conflicting payload on op 1001 is rejected!
            let retry_gen = tx
                .submit_conditional_batch(2, 1001, 0xAAAA, 1, 77, 111, false, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let payload_conflict = tx
                .submit_conditional_batch(2, 1001, 0xDEAD, 1, 77, 999, false, &mut alloc)
                == Err(AtlasError::ConflictingPayload);
            let changed_precondition = tx
                .submit_conditional_batch(2, 1001, 0xAAAA, 2, 77, 111, false, &mut alloc)
                == Err(AtlasError::ConflictingPayload);
            // Replay the old takeover after the current writer has recovered the
            // batch. A stale writer with the correct data generation stays fenced.
            let stale_takeover =
                tx.takeover_appender(1, &mut alloc) == Err(AtlasError::FencedAppender);
            let delayed_writer = tx
                .submit_conditional_batch(1, 1004, 0xDDDD, 2, 77, 444, false, &mut alloc)
                == Err(AtlasError::FencedAppender);
            let active_appender = tx.active_appender_id();
            tx.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let reconciled =
                lost && gen_after_takeover == retry_gen && tx.local_get(77) == Some(111);
            if !(stalled_proj.applied_seq() == 0
                && reconciled
                && old_fenced
                && stale_rejected
                && retry_gen == 2
                && payload_conflict
                && changed_precondition
                && stale_takeover
                && delayed_writer
                && active_appender == 2
                && tx.durable_commits().len() == 1)
            {
                return Err("fos-75i1 invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-75i1\",\"case\":\"{case_id}\",\"lost_reply_reconciled\":{reconciled},\"stale_second_rejected\":{stale_rejected},\"old_appender_fenced\":{old_fenced},\"changed_precondition_rejected\":{changed_precondition},\"changed_payload_rejected\":{payload_conflict},\"stale_takeover_rejected\":{stale_takeover},\"delayed_writer_fenced\":{delayed_writer},\"active_appender\":{active_appender},\"generation\":{retry_gen},\"durable_commits\":{}}}",
                tx.durable_commits().len()
            );
            Ok(())
        }
        "fos-8m3d-cancel-lagging-replica-preserves-cut-and-real-lag" => {
            let log = [
                mk_upsert(1, 1, 1, 1, 10, 100, false),
                mk_upsert(2, 2, 1, 1, 10, 200, false),
                mk_upsert(3, 3, 1, 1, 10, 300, false),
                mk_upsert(4, 4, 1, 1, 10, 400, false),
            ];
            let mut r = AtlasReplica::new();
            r.apply_batch_with_cut(&log[..1], None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Cancel apply midway on batch 2..=4 -> preserves applied_seq=1, zero partial rows, real lag = 4 - 1 = 3!
            let aborted = r.apply_batch_with_cut(&log[1..], Some(2), &mut alloc)
                == Err(AtlasError::BatchAborted);
            let scope = CallerScope {
                allowed_zone: 1,
                max_label: 5,
                budget_rows: 100,
            };
            let q = r
                .execute_scoped_query(StatementKind::Select, scope, None, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            r.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let preserved = aborted && r.applied_seq() == 1 && q.cut_seq == 1;
            let no_partial = q.visible_count == 1 && q.value_sum == 100 && q.scanned_cost == 1;
            let lag = r.lag(4);
            if !(preserved && no_partial && lag == 3) {
                return Err("fos-8m3d invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-8m3d\",\"case\":\"{case_id}\",\"prior_seq_preserved\":{preserved},\"zero_partial_rows\":{no_partial},\"real_lag\":{lag},\"cut\":{},\"visible\":{},\"sum\":{}}}",
                q.cut_seq, q.visible_count, q.value_sum
            );
            Ok(())
        }
        "fos-ac8w-unknown-never-skippable-authority-record-halts-projector" => {
            let mut r = AtlasReplica::new();
            r.apply_batch_with_cut(&[mk_upsert(1, 1, 1, 1, 1, 10, false)], None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Inject unknown schema_ver=99 Intent record WITH a forged `optional_hint: true`!
            let bad_auth = AtlasLogRecord {
                seq: 2,
                schema_ver: 99,
                kind: AtlasRecordKind::Intent,
                optional_hint: true,
                row_id: 2,
                zone_id: 1,
                principal_id: 1,
                label_level: 1,
                join_key: 1,
                value: 20,
                poison_predicate: false,
            };
            let halted_err = r.apply_batch_with_cut(&[bad_auth], None, &mut alloc)
                == Err(AtlasError::NeverSkippableUnknownVersion);
            // Subsequent apply while halted MUST fail closed with ProjectorHalted!
            let still_halted =
                r.apply_batch_with_cut(&[mk_upsert(2, 3, 1, 1, 1, 30, false)], None, &mut alloc)
                    == Err(AtlasError::ProjectorHalted);
            r.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(halted_err && still_halted && r.is_halted() && r.applied_seq() == 1) {
                return Err("fos-ac8w invariant mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ac8w\",\"case\":\"{case_id}\",\"halted_before_unknown\":{},\"applied_seq_stopped\":{},\"forged_optional_rejected\":{halted_err}}}",
                still_halted && r.is_halted(),
                r.applied_seq()
            );
            Ok(())
        }
        "fos-gcl9-isolated-replicas-match-genesis-rebuild-digest-and-queries" => {
            let log = [
                mk_upsert(1, 1, 1, 1, 42, 10, false),
                mk_upsert(2, 2, 2, 1, 42, 20, false),
                mk_upsert(3, 3, 1, 2, 42, 30, false),
                mk_upsert(4, 1, 1, 1, 42, 15, false),
            ];
            let mut r1 = AtlasReplica::new();
            r1.apply_batch_with_cut(&log[..2], None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            r1.apply_batch_with_cut(&log[2..], None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let mut r2 = AtlasReplica::new();
            for i in 0..log.len() {
                r2.apply_batch_with_cut(&log[i..=i], None, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
            }

            let mut genesis = AtlasReplica::new();
            genesis
                .apply_batch_with_cut(&log, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let scope = CallerScope {
                allowed_zone: 1,
                max_label: 2,
                budget_rows: 100,
            };
            let q1 = r1
                .execute_scoped_query(StatementKind::Select, scope, Some(42), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let q2 = r2
                .execute_scoped_query(StatementKind::Select, scope, Some(42), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let qg = genesis
                .execute_scoped_query(StatementKind::Select, scope, Some(42), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let replicas_match = r1.canonical_digest() == r2.canonical_digest();
            let rebuilt = r1.canonical_digest() == genesis.canonical_digest();
            let queries_match = q1 == q2 && q1 == qg;
            if !(replicas_match
                && rebuilt
                && queries_match
                && q1.cut_seq == 4
                && q1.visible_count == 2
                && q1.value_sum == 45
                && q1.join_match_count == 4
                && q1.scanned_cost == 2)
            {
                return Err("fos-gcl9 replica/genesis divergence".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-gcl9\",\"case\":\"{case_id}\",\"replica_digests_equal\":{replicas_match},\"genesis_digest_equal\":{rebuilt},\"authorized_queries_equal\":{queries_match},\"cut\":{},\"visible\":{},\"sum\":{},\"join_pairs\":{},\"cost\":{}}}",
                q1.cut_seq, q1.visible_count, q1.value_sum, q1.join_match_count, q1.scanned_cost
            );
            Ok(())
        }
        "fos-ho0r-scope-precedes-join-and-aggregate-excludes-hidden-duplicate" => {
            let log = [
                mk_upsert(1, 100, 1, 1, 777, 10, false), // visible in zone 1
                mk_upsert(2, 200, 99, 1, 777, 999, false), // hidden duplicate in zone 99 with SAME join_key=777!
            ];
            let mut r = AtlasReplica::new();
            r.apply_batch_with_cut(&log, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let scope = CallerScope {
                allowed_zone: 1,
                max_label: 1,
                budget_rows: 10,
            };
            let q = r
                .execute_scoped_query(StatementKind::Select, scope, Some(777), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Negative control: unsafe post-filter mutant leaks the hidden duplicate (count=2)!
            let mutant = r.unsafe_postfilter_join_mutant(scope, 777);
            r.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(q.join_match_count == 1 && q.visible_count == 1 && mutant == 2) {
                return Err("fos-ho0r join scoping mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-ho0r\",\"case\":\"{case_id}\",\"scoped_join_count\":{},\"mutant_leaked_count\":{mutant},\"visible\":{}}}",
                q.join_match_count, q.visible_count
            );
            Ok(())
        }
        "fos-nwc7-hidden-rows-do-not-alter-budget-cost-or-trigger-errors" => {
            // Replica A: 3 visible rows, 0 hidden rows!
            let mut ra = AtlasReplica::new();
            ra.apply_batch_with_cut(
                &[
                    mk_upsert(1, 1, 1, 1, 10, 5, false),
                    mk_upsert(2, 2, 1, 1, 10, 6, false),
                    mk_upsert(3, 3, 1, 1, 10, 7, false),
                ],
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // Replica B: IDENTICAL 3 visible rows + 50 hidden rows in zone 99 & above max_label WITH `poison_predicate: true`!
            let mut rb = AtlasReplica::new();
            rb.apply_batch_with_cut(
                &[
                    mk_upsert(1, 1, 1, 1, 10, 5, false),
                    mk_upsert(2, 2, 1, 1, 10, 6, false),
                    mk_upsert(3, 3, 1, 1, 10, 7, false),
                ],
                None,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            for k in 0..50u64 {
                let seq = 4 + k;
                let (z, lbl) = if k % 2 == 0 { (99, 1) } else { (1, 9) };
                rb.apply_batch_with_cut(
                    &[mk_upsert(seq, 1000 + k, z, lbl, 10, 999, true)],
                    None,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            }

            // Tight fixed budget of EXACTLY 3 rows! If hidden rows charged even 1 unit of budget or
            // ran poison_predicate, Replica B would fail!
            let scope = CallerScope {
                allowed_zone: 1,
                max_label: 1,
                budget_rows: 3,
            };
            let qa = ra
                .execute_scoped_query(StatementKind::Select, scope, Some(10), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let qb = rb
                .execute_scoped_query(StatementKind::Select, scope, Some(10), None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Non-SELECT statements MUST be unconditionally refused!
            let non_select_refused =
                rb.execute_scoped_query(StatementKind::Insert, scope, None, None, &mut alloc)
                    == Err(AtlasError::NonSelectStatementRefused)
                    && rb.execute_scoped_query(
                        StatementKind::Pragma,
                        scope,
                        None,
                        None,
                        &mut alloc,
                    ) == Err(AtlasError::NonSelectStatementRefused);
            if !(qa.visible_count == qb.visible_count
                && qa.value_sum == qb.value_sum
                && qa.join_match_count == qb.join_match_count
                && qa.scanned_cost == qb.scanned_cost
                && qa.scanned_cost == 3
                && non_select_refused)
            {
                return Err("fos-nwc7 cost or poison-row leakage detected".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-nwc7\",\"case\":\"{case_id}\",\"costs_identical\":{},\"results_identical\":{},\"poison_hidden_ignored\":{},\"non_select_refused\":{non_select_refused},\"plain_cost\":{},\"hidden_cost\":{},\"plain_sum\":{},\"hidden_sum\":{}}}",
                qa.scanned_cost == qb.scanned_cost,
                qa.visible_count == qb.visible_count
                    && qa.value_sum == qb.value_sum
                    && qa.join_match_count == qb.join_match_count,
                qb.scanned_cost == 3,
                qa.scanned_cost,
                qb.scanned_cost,
                qa.value_sum,
                qb.value_sum
            );
            Ok(())
        }
        other => Err(format!("unknown sta03 case `{other}`")),
    }
}

fn cmd_agt04(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::mcp_gateway::{
        CAP_ATLAS_QUERY, CAP_LEASE_ACQUIRE, CAP_MAIL_SEND, McpCallRequest, McpGateway, McpResponse,
        NativeErrorCode, ProtocolErrorCode, ToolDef, ToolTier,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut gw = McpGateway::new();
    // Register Core, Extended, and CompatAlias tools!
    gw.register_tool(
        ToolDef {
            tool_id: 1,
            method_id: 100,
            category_tag: 1,
            required_cap: CAP_ATLAS_QUERY,
            tier: ToolTier::Core,
            requires_non_zero_arg: false,
        },
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;
    gw.register_tool(
        ToolDef {
            tool_id: 2,
            method_id: 200,
            category_tag: 2,
            required_cap: CAP_MAIL_SEND,
            tier: ToolTier::Core,
            requires_non_zero_arg: true,
        },
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;
    gw.register_tool(
        ToolDef {
            tool_id: 3,
            method_id: 300,
            category_tag: 2,
            required_cap: CAP_LEASE_ACQUIRE,
            tier: ToolTier::Extended,
            requires_non_zero_arg: true,
        },
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;
    gw.register_tool(
        ToolDef {
            tool_id: 4,
            method_id: 200,
            category_tag: 2,
            required_cap: CAP_MAIL_SEND,
            tier: ToolTier::CompatAlias {
                target_method_id: 200,
            },
            requires_non_zero_arg: true,
        },
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;
    gw.open_session(
        1,
        77,
        CAP_ATLAS_QUERY | CAP_MAIL_SEND | CAP_LEASE_ACQUIRE,
        &mut alloc,
    )
    .map_err(|e| format!("{e:?}"))?;

    match case_id {
        "fos-jaz-channel-grant-removal-narrows-discovery-search-and-invoke" => {
            let before_core = gw
                .discover_core_tools(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let before_cat = gw
                .search_catalogue(1, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Remove CAP_MAIL_SEND and CAP_LEASE_ACQUIRE from channel grant!
            gw.revoke_channel_grant(1, CAP_MAIL_SEND | CAP_LEASE_ACQUIRE)
                .map_err(|e| format!("{e:?}"))?;
            let after_core = gw
                .discover_core_tools(1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let after_cat = gw
                .search_catalogue(1, 2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let invoke_mail = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id: 2,
                    arg_value: 9,
                },
            );
            let invoke_ext = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id: 3,
                    arg_value: 9,
                },
            );
            let discovery_narrowed =
                before_core.as_slice() == [1, 2] && after_core.as_slice() == [1];
            let search_narrowed = before_cat.as_slice() == [2, 3] && after_cat.is_empty();
            let invoke_refused = matches!(
                invoke_mail,
                McpResponse::ToolResult { is_error: true, envelope }
                if !envelope.ok && envelope.error_code == NativeErrorCode::PermissionDenied
            ) && matches!(
                invoke_ext,
                McpResponse::ToolResult { is_error: true, envelope }
                if !envelope.ok && envelope.error_code == NativeErrorCode::PermissionDenied
            );
            gw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(discovery_narrowed && search_narrowed && invoke_refused) {
                return Err("fos-jaz channel grant narrowing mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-jaz\",\"case\":\"{case_id}\",\"discovery_narrowed\":true,\"catalogue_search_narrowed\":true,\"invocation_refused\":true}}"
            );
            Ok(())
        }
        "fos-mz6-alias-denial-flagged-tool-result-vs-malformed-protocol-error" => {
            // Revoke CAP_MAIL_SEND so both native `mail.send` (tool 2) and compat alias `send_message` (tool 4) deny!
            gw.revoke_channel_grant(1, CAP_MAIL_SEND)
                .map_err(|e| format!("{e:?}"))?;
            let native_denial = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id: 2,
                    arg_value: 42,
                },
            );
            let alias_denial = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id: 4,
                    arg_value: 42,
                },
            );
            // Malformed requests (bad framing, bad param type, missing non-zero arg, unknown method) -> ProtocolError!
            let malformed_frame = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: false,
                    params_well_typed: true,
                    tool_id: 4,
                    arg_value: 42,
                },
            );
            let malformed_params = gw.invoke_mcp(
                1,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: false,
                    tool_id: 4,
                    arg_value: 42,
                },
            );
            let alias_matches = alias_denial == native_denial;
            let alias_is_tool_err = matches!(
                alias_denial,
                McpResponse::ToolResult { is_error: true, envelope }
                if !envelope.ok && envelope.method_id == 200 && envelope.error_code == NativeErrorCode::PermissionDenied
            );
            let malformed_proto = malformed_frame
                == McpResponse::ProtocolError(ProtocolErrorCode::ParseError)
                && malformed_params == McpResponse::ProtocolError(ProtocolErrorCode::InvalidParams);
            gw.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(alias_matches && alias_is_tool_err && malformed_proto) {
                return Err("fos-mz6 alias denial vs malformed protocol error mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mz6\",\"case\":\"{case_id}\",\"alias_denial_matches_native_envelope\":true,\"alias_denial_is_tool_error\":true,\"malformed_is_protocol_error\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown agt04 case `{other}`")),
    }
}

fn cmd_agt06(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::mail_leases::{
        ContactPolicy, MailLeaseError, MailLeaseRuntime, MediationLevel,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MailLeaseRuntime::new(MediationLevel::KernelEnforced);
    match case_id {
        "fos-fz7l-aliased-path-enforces-actual-object-lease-authority" => {
            // Bind TWO distinct paths (0xA11A and 0xB22B) to the SAME canonical object_id=42!
            rt.bind_path_alias(0xA11A, 42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.bind_path_alias(0xB22B, 42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let tok = rt
                .acquire_lease(10, 2, 0xA11A, 0xDEAD, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Conflicting mutation via SECOND path alias without valid token MUST fail closed!
            let alias_refused = matches!(
                rt.validate_mutation(2, 0xB22B, None),
                Err(MailLeaseError::LeaseHeld(c)) if c.object_id == 42 && c.reason_omitted
            );
            // Holder's mutation via SECOND path alias WITH valid object lease token succeeds!
            rt.validate_mutation(2, 0xB22B, Some(tok))
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !alias_refused {
                return Err("fos-fz7l alias lease check failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-fz7l\",\"case\":\"{case_id}\",\"alias_mutation_refused\":true,\"holder_alias_mutation_ok\":true}}"
            );
            Ok(())
        }
        "fos-iucp-cursor-resumes-across-restart-and-reboot-invalidates-lease" => {
            rt.register_mailbox(1, 1, ContactPolicy::Open, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_mailbox(2, 1, ContactPolicy::Open, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s1 = rt
                .send_mail(1, 1, 2, 101, 1, 0x111, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = rt
                .send_mail(1, 1, 2, 102, 1, 0x222, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Recipient acknowledges s1, receives s2, then restarts BEFORE acking s2!
            rt.ack_cursor(2, s1).map_err(|e| format!("{e:?}"))?;
            let before_restart = rt
                .poll_inbox_from_cursor(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Reconnect / restart polls from durable cursor -> gets ONLY s2 (never s1!), then after ack gets empty!
            let after_restart = rt
                .poll_inbox_from_cursor(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.ack_cursor(2, s2).map_err(|e| format!("{e:?}"))?;
            let after_ack = rt
                .poll_inbox_from_cursor(2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let resumed_ok = before_restart.len() == 1
                && after_restart.len() == 1
                && after_restart.as_slice()[0].event_seq == s2
                && after_ack.is_empty();

            // Reboot invalidates pre-reboot lease tokens & requires fresh acquisition under boot_gen+1!
            rt.bind_path_alias(0x9001, 99, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let old_tok = rt
                .acquire_lease(1, 1, 0x9001, 0x1, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let new_bg = rt.reboot();
            let pre_reboot_refused = rt.validate_mutation(1, 0x9001, Some(old_tok))
                == Err(MailLeaseError::StaleBootGeneration);
            let fresh_tok = rt
                .acquire_lease(1, 1, 0x9001, 0x2, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.validate_mutation(1, 0x9001, Some(fresh_tok))
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(resumed_ok && new_bg == 2 && pre_reboot_refused && fresh_tok.boot_gen == 2) {
                return Err("fos-iucp cursor or reboot lease invalidation mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-iucp\",\"case\":\"{case_id}\",\"resumed_unacked_without_dup\":true,\"pre_reboot_token_refused\":true,\"fresh_post_reboot_lease_ok\":true}}"
            );
            Ok(())
        }
        "fos-rf41-cross-clearance-conflict-omits-reason-and-redacts-metadata" => {
            rt.bind_path_alias(0x7001, 70, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _tok = rt
                .acquire_lease(100, 3, 0x7001, 0x5EC4_E700, 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Low-clearance caller (clearance=1 < holder_clearance=3) contends for lease!
            let low_conflict = rt.acquire_lease(200, 1, 0x7001, 0x1, 50, &mut alloc);
            let (reason_omitted, holder_redacted) = match low_conflict {
                Err(MailLeaseError::LeaseHeld(c)) => (
                    c.reason_omitted,
                    c.holder_principal.is_none() && c.protected_metadata_redacted,
                ),
                _ => (false, false),
            };
            // High-clearance caller (clearance=3) still gets reason_omitted=true!
            let high_reason_omitted = matches!(
                rt.acquire_lease(201, 3, 0x7001, 0x1, 50, &mut alloc),
                Err(MailLeaseError::LeaseHeld(c)) if c.reason_omitted && c.holder_principal == Some(100)
            );
            // Forced R2 revoke returns fence receipt and NEVER gives revoker a live lease!
            let receipt = rt
                .force_revoke_lease(0x7001)
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(reason_omitted
                && holder_redacted
                && high_reason_omitted
                && !receipt.revoker_received_live_lease)
            {
                return Err("fos-rf41 conflict redaction or revoke fence mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-rf41\",\"case\":\"{case_id}\",\"reason_omitted\":true,\"holder_redacted_low_clearance\":true,\"revoke_no_live_lease\":true}}"
            );
            Ok(())
        }
        "fos-s37n-forged-sender-refused-and-duplicate-delivery-single-event" => {
            rt.register_mailbox(10, 1, ContactPolicy::Open, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.register_mailbox(20, 1, ContactPolicy::Open, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Forged sender claim (cx=10 claiming sender=99) MUST fail closed!
            let forged_refused = rt.send_mail(10, 99, 20, 500, 2, 0xBEEF, &mut alloc)
                == Err(MailLeaseError::ForgedSenderDenied);
            // Valid send + duplicate delivery of same client_msg_key -> single recipient event!
            let seq_a = rt
                .send_mail(10, 10, 20, 501, 3, 0xCAFE, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let seq_b = rt
                .send_mail(10, 10, 20, 501, 3, 0xCAFE, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let inbox = rt
                .poll_inbox_from_cursor(20, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let taint_raised = rt.mailbox(20).is_some_and(|m| m.taint_label == 3);
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(forged_refused
                && seq_a == 1
                && seq_b == 1
                && inbox.len() == 1
                && inbox.as_slice()[0].sender_principal == 10
                && taint_raised)
            {
                return Err("fos-s37n sender attribution or deduplication mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-s37n\",\"case\":\"{case_id}\",\"forged_sender_refused\":true,\"single_recipient_event\":true,\"taint_label_raised\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown agt06 case `{other}`")),
    }
}

fn cmd_agt05(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::sessiond::{JournalEventKind, SessionError, SessionRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SessionRuntime::new();
    match case_id {
        "fos-bcuw-alias-reuse-gets-separate-principals-and-isolated-handles" => {
            // Register TWO sessions reusing the exact same human alias_hash = 0xA11A5!
            let s1 = rt
                .register_session(1, 0xA11A5, 0xD001, 0xB001, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = rt
                .register_session(1, 0xA11A5, 0xD001, 0xB002, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let h1 = rt
                .mint_zone_handle(s1.session_id, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let h2 = rt
                .mint_zone_handle(s2.session_id, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Own handles succeed; cross-zone access MUST fail closed!
            rt.access_zone_handle(s1.session_id, h1)
                .map_err(|e| format!("{e:?}"))?;
            rt.access_zone_handle(s2.session_id, h2)
                .map_err(|e| format!("{e:?}"))?;
            let cross_12 = rt.access_zone_handle(s2.session_id, h1)
                == Err(SessionError::HandleIsolationDenied);
            let cross_21 = rt.access_zone_handle(s1.session_id, h2)
                == Err(SessionError::HandleIsolationDenied);
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            if !(s1.principal_id != s2.principal_id
                && s1.exec_zone_id != s2.exec_zone_id
                && cross_12
                && cross_21)
            {
                return Err("fos-bcuw alias isolation invariant failed".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-bcuw\",\"case\":\"{case_id}\",\"separate_principals\":true,\"separate_exec_zones\":true,\"cross_zone_handle_denied\":true}}"
            );
            Ok(())
        }
        "fos-3mhu-interleaved-same-timestamp-journals-preserve-causal-chains" => {
            let s1 = rt
                .register_session(1, 0x1111, 1, 1, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let s2 = rt
                .register_session(1, 0x2222, 1, 1, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Interleave events from BOTH sessions at the EXACT SAME timestamp_tick = 500!
            let e1_a = rt
                .append_journal_event(
                    s1.session_id,
                    500,
                    JournalEventKind::Start,
                    0,
                    None,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let e2_a = rt
                .append_journal_event(
                    s2.session_id,
                    500,
                    JournalEventKind::Start,
                    0,
                    None,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let e1_b = rt
                .append_journal_event(
                    s1.session_id,
                    500,
                    JournalEventKind::ToolCall,
                    0,
                    None,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let e2_b = rt
                .append_journal_event(
                    s2.session_id,
                    500,
                    JournalEventKind::Checkpoint,
                    0,
                    None,
                    false,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let j1 = rt
                .session_journal(s1.session_id, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let j2 = rt
                .session_journal(s2.session_id, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let isolated = j1.len() == 2
                && j2.len() == 2
                && e1_b.prev_causal_hash == e1_a.entry_hash
                && e2_b.prev_causal_hash == e2_a.entry_hash
                && e1_b.prev_causal_hash != e2_a.entry_hash;
            if !isolated {
                return Err("fos-3mhu interleaved causal chain mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-3mhu\",\"case\":\"{case_id}\",\"same_timestamp_interleaved\":true,\"causal_chains_isolated\":true}}"
            );
            Ok(())
        }
        "fos-rnc7-replay-and-explain-hosted-denial-withholds-prompt-bytes" => {
            let s = rt
                .register_session(1, 0x3333, 1, 1, 10, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let secret_prompt = rt
                .store_labelled_prompt(3, b"TOP_SECRET_USER_PROMPT", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.append_journal_event(
                s.session_id,
                10,
                JournalEventKind::Start,
                0,
                None,
                false,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            rt.append_journal_event(
                s.session_id,
                11,
                JournalEventKind::PromptRef,
                0,
                Some(secret_prompt),
                true,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            rt.append_journal_event(
                s.session_id,
                12,
                JournalEventKind::EffectDenied,
                403,
                Some(secret_prompt),
                false,
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Replay & explain as high-clearance (3) vs low-clearance (1)!
            let hi_replay = rt
                .replay_session(s.session_id, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let lo_replay = rt
                .replay_session(s.session_id, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let hi_explain = rt
                .explain_session(s.session_id, 3, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let lo_explain = rt
                .explain_session(s.session_id, 1, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            rt.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let order_matches = hi_replay.len() == lo_replay.len()
                && lo_replay.len() == 3
                && hi_replay
                    .as_slice()
                    .iter()
                    .zip(lo_replay.as_slice().iter())
                    .all(|(a, b)| {
                        a.session_seq == b.session_seq
                            && a.kind == b.kind
                            && a.reason_code == b.reason_code
                    });
            let zero_exposed = lo_replay
                .as_slice()
                .iter()
                .all(|v| v.prompt_bytes_exposed == 0 && v.prompt_digest.is_none());
            if !(order_matches
                && zero_exposed
                && hi_explain.last_denial_reason == Some(403)
                && lo_explain.last_denial_reason == Some(403)
                && lo_explain.withheld_prompt_count == 2)
            {
                return Err("fos-rnc7 replay/explain prompt withholding mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-rnc7\",\"case\":\"{case_id}\",\"denial_reason_matches\":true,\"event_order_matches\":true,\"prompt_bytes_exposed\":0,\"prompt_withheld\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown agt05 case `{other}`")),
    }
}

fn cmd_gft07(case_id: &str) -> Result<(), String> {
    use fos_nucleus_region::graft_sockets::{
        EPIPE, GraftSockError, GraftStreamSocket, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, SHUT_WR,
        SockAddrIn, run_busybox_http_fetch, run_busybox_tcp_echo,
    };
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-75pq-half-close-unread-bytes-byte-order-eof-and-readiness" => {
            // The in-memory transport drives the guest's TCP state machine.
            let peer = SockAddrIn::from_host([127, 0, 0, 1], 8080);
            let nbo_ok = peer.port_be == [0x1F, 0x90]
                && peer.host_port() == 8080
                && peer.ipv4_u32_be() == 0x7F00_0001;
            let mut sock = GraftStreamSocket::new(3);
            sock.connect(peer).map_err(|e| format!("{e:?}"))?;
            // Match the Linux probe's byte order and both directions of the close.
            sock.peer_deliver_chunk(b"UNREAD_PAYLOAD", &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let ready_before = sock.poll_readiness();
            sock.sys_shutdown(SHUT_WR).map_err(|e| format!("{e:?}"))?;
            let epipe_after = sock.sys_send(b"NOPE", &mut alloc)
                == Err(GraftSockError::Errno(EPIPE))
                && sock.tx_bytes().is_empty();
            let ready_half = sock.poll_readiness();
            sock.peer_send_fin().map_err(|e| format!("{e:?}"))?;
            let ready_peer_fin = sock.poll_readiness();
            let mut buf = [0u8; 32];
            let first = sock.sys_recv(&mut buf[..3]).map_err(|e| format!("{e:?}"))?;
            let second = sock.sys_recv(&mut buf[3..]).map_err(|e| format!("{e:?}"))?;
            let mut empty = [0xa5];
            let eof = sock.sys_recv(&mut empty).map_err(|e| format!("{e:?}"))?;
            sock.verify_invariants().map_err(|e| format!("{e:?}"))?;
            let masks = [
                ready_before,
                ready_half,
                ready_peer_fin,
                sock.poll_readiness(),
            ];
            let ready = POLLIN | POLLOUT;
            let done = ready | POLLRDHUP | POLLHUP;
            let readiness_exact = masks == [ready, ready, done, done];
            if !(nbo_ok
                && epipe_after
                && (first, second, eof) == (3, 11, 0)
                && &buf[..14] == b"UNREAD_PAYLOAD"
                && empty == [0xa5]
                && readiness_exact)
            {
                return Err("fos-75pq half-close or readiness mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-75pq\",\"case\":\"{case_id}\",\"network_byte_order_exact\":true,\"epipe_after_shut_wr\":true,\"unread_drained_then_eof\":true,\"poll_readiness_exact\":true,\"poll_masks\":{masks:?},\"reads\":[{first},{second},{eof}]}}"
            );
            Ok(())
        }
        "fos-p3cu-fragmented-tcp-echo-and-http-fetch-complete-busybox-output" => {
            let peer = SockAddrIn::from_host([127, 0, 0, 1], 80);
            // 1. Fragmented BusyBox TCP echo across 1-byte and tiny uneven peer segments!
            let payload = b"hello-from-busybox-echo-42";
            let echo_frags: [&[u8]; 6] = [b"h", b"ello", b"-fr", b"om-busy", b"box-echo", b"-42"];
            let (echoed, echo_rc) = run_busybox_tcp_echo(peer, payload, &echo_frags, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // 2. Fragmented BusyBox HTTP/1.1 fetch splitting status line, headers, CRLFCRLF, and body!
            let req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            let http_frags: [&[u8]; 7] = [
                b"HTTP/1.1 ",
                b"200 OK\r\nCon",
                b"tent-Length: ",
                b"16\r\n\r",
                b"\nfranken",
                b"-os-",
                b"ready",
            ];
            let (http_out, http_body) = run_busybox_http_fetch(peer, req, &http_frags, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // 3. Negative controls: truncated body and HTTP framing smuggling MUST be rejected!
            let trunc_frags: [&[u8]; 2] =
                [b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n", b"short"];
            let trunc_rejected = run_busybox_http_fetch(peer, req, &trunc_frags, &mut alloc).err()
                == Some(GraftSockError::HttpTruncated);
            let spoof_hdr: [&[u8]; 1] =
                [b"HTTP/1.1 200 OK\r\nX-Note: Content-Length: 5\r\n\r\nhello"];
            let dup_cl: [&[u8]; 1] =
                [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 2\r\n\r\nhello"];
            let te_cl: [&[u8]; 1] = [
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
            ];
            let lower_cl: [&[u8]; 1] = [b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello"];
            let lower_ok = match run_busybox_http_fetch(peer, req, &lower_cl, &mut alloc) {
                Ok((o, b)) => o.content_length == 5 && b.as_slice() == b"hello",
                Err(_) => false,
            };
            if run_busybox_http_fetch(peer, req, &spoof_hdr, &mut alloc).err()
                != Some(GraftSockError::HttpMalformed)
                || run_busybox_http_fetch(peer, req, &dup_cl, &mut alloc).err()
                    != Some(GraftSockError::HttpMalformed)
                || run_busybox_http_fetch(peer, req, &te_cl, &mut alloc).err()
                    != Some(GraftSockError::HttpMalformed)
                || !lower_ok
            {
                return Err(
                    "fos-p3cu HTTP header smuggling/case-insensitivity check failed".into(),
                );
            }

            if !(echo_rc == 0
                && echoed.as_slice() == payload
                && http_out.status_code == 200
                && http_out.exit_status == 0
                && http_out.content_length == 16
                && http_body.as_slice() == b"franken-os-ready")
            {
                return Err("fos-p3cu unexpected echo, HTTP status or body".into());
            }
            if !trunc_rejected {
                return Err("fos-p3cu truncated HTTP body was not rejected".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-p3cu\",\"case\":\"{case_id}\",\"echo_exact\":true,\"http_200_exact\":true,\"truncated_http_rejected\":true,\"exit_status\":{echo_rc},\"http_exit_status\":{},\"echo_bytes\":{},\"body_bytes\":{},\"echo_fragments\":{},\"http_fragments\":{}}}",
                http_out.exit_status,
                echoed.len(),
                http_body.len(),
                echo_frags.len(),
                http_frags.len()
            );
            Ok(())
        }
        other => Err(format!("unknown gft07 case `{other}`")),
    }
}

fn fb_sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, word) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn fb_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fb_encode_file_blocks(boot_id: &str, owner_gen: u32, body: &[u8]) -> Result<[u8; 512], String> {
    let bid = boot_id.as_bytes();
    let total = 20usize
        .checked_add(bid.len())
        .and_then(|v| v.checked_add(body.len()))
        .ok_or("first-breath block payload overflow")?;
    if total > 512 {
        return Err(format!(
            "first-breath file payload too large ({total} > 512)"
        ));
    }
    let mut buf = [0u8; 512];
    buf[0..8].copy_from_slice(b"FOSG1FB1");
    buf[8..12].copy_from_slice(&owner_gen.to_le_bytes());
    buf[12..16].copy_from_slice(&(bid.len() as u32).to_le_bytes());
    buf[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    buf[20..20 + bid.len()].copy_from_slice(bid);
    buf[20 + bid.len()..20 + bid.len() + body.len()].copy_from_slice(body);
    Ok(buf)
}

fn fb_decode_file_blocks(buf: &[u8; 512]) -> Option<(String, u32, Vec<u8>)> {
    if &buf[0..8] != b"FOSG1FB1" {
        return None;
    }
    let owner_gen = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let bid_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let body_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let end = 20usize.checked_add(bid_len)?.checked_add(body_len)?;
    if end > 512 {
        return None;
    }
    let bid = std::str::from_utf8(&buf[20..20 + bid_len])
        .ok()?
        .to_string();
    let body = buf[20 + bid_len..end].to_vec();
    Some((bid, owner_gen, body))
}

// First Breath composes the existing simulator mechanisms. The supervisor has its
// own slot IDs. Bind each one to an actual funded child for that incarnation.
#[derive(Clone, Copy)]
struct FbService {
    name: &'static str,
    id: u64,
    slot: u64,
    region: usize,
    generation: u32,
}

impl FbService {
    fn instance(self) -> Instance {
        Instance {
            generation: self.generation,
            token: self.slot,
            region: self.region,
        }
    }
}

struct FbLab<'a> {
    boot: &'a str,
    fault: &'a str,
    alloc: AllocBudget,
    sup: InitSupervisor,
    route: ServiceRoute,
    regions: RegionRuntime,
    ipc: IpcRuntime,
    disk: BlockDeviceRuntime,
    seq: u64,
    audit: Vec<(u64, String)>,
    dropped: usize,
    serial: Vec<&'static str>,
    echoes: usize,
}

struct FbRound {
    peer: String,
    client: String,
    cut: String,
    frontier: u64,
    receipt: Option<FbReceipt>,
}

struct FbReceipt {
    request: String,
    call: CallId,
    token: ReplyToken,
    server: ThreadId,
    endpoints: (EndpointRef, EndpointRef),
}

fn fb_err(error: impl std::fmt::Debug) -> String {
    format!("first-breath: {error:?}")
}

impl FbLab<'_> {
    const CAPACITY: usize = 32;
    const START: u64 = 2;
    const BLOCKS: usize = 512 / SIM_BLOCK_BYTES;

    fn tick(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn record(&mut self, service: FbService, event: &str, request: Option<&str>) {
        if self.audit.len() == Self::CAPACITY {
            self.dropped += 1;
            return;
        }
        let FbService {
            name,
            generation,
            region,
            ..
        } = service;
        let binding = request.map_or_else(String::new, |id| format!(r#","request_id":"{id}""#));
        let row = format!(
            r#"{{"seq":{},"boot_id":{},"event":"{event}","service":"{name}","generation":{generation},"region_id":{region}{binding}}}"#,
            self.seq,
            fb_json_escape(self.boot)
        );
        self.audit.push((self.seq, row));
    }

    fn lifecycle(&mut self, owner: FbService, kind: AuditEventKind) -> Result<(), String> {
        let line = self.sup.audit_ring().last().ok_or("missing init event")?;
        if line.service_id != owner.id
            || line.region_id != owner.slot
            || line.tick != self.seq
            || line.event_kind != kind
        {
            return Err("supervisor and funded service disagree".into());
        }
        let event = match kind {
            AuditEventKind::ServiceReady => "service_ready",
            AuditEventKind::ServiceFault => "service_stopped",
            AuditEventKind::RegionClosed => "service_closed",
            _ => return Err("unexpected service transition".into()),
        };
        self.record(owner, event, None);
        Ok(())
    }

    fn require_ready(&self, owner: FbService) -> Result<(), String> {
        let slot = self.sup.service_slot(owner.id).ok_or("unknown service")?;
        if slot.state != ServiceLifecycle::Ready
            || slot.active_instances != 1
            || slot.start_count != owner.generation
            || slot.active_region_id != owner.slot
            || self.account(owner.region)?.phase != RegionPhase::Open
        {
            return Err("inactive service generation".into());
        }
        Ok(())
    }

    fn account(&self, id: usize) -> Result<&fos_nucleus_region::RegionAccount, String> {
        self.regions
            .accounts()
            .get(id)
            .ok_or_else(|| format!("missing funded child {id}"))
    }

    fn dispatch(&mut self, owner: FbService, event: &str, request: &str) -> Result<u64, String> {
        self.require_ready(owner)?;
        let seq = self.tick();
        self.sup
            .emit_ordinary_audit(seq, owner.id, &mut self.alloc)
            .map_err(fb_err)?;
        if self.fault == "lost-send-observation" && owner.generation == 1 && event == "service_send"
        {
            self.dropped += 1;
        } else {
            self.record(owner, event, Some(request));
        }
        Ok(seq)
    }

    fn start(
        &mut self,
        id: u64,
        name: &'static str,
        restart: Option<u64>,
    ) -> Result<FbService, String> {
        let region = match self
            .regions
            .step(RegionOp::Carve(ROOT_REGION, 16), &mut self.alloc)
        {
            Ok(RegionReply::Child(id)) => id,
            other => return Err(format!("carve {name}: {other:?}")),
        };
        let slot = if let Some(earliest) = restart {
            self.seq = self.tick().max(earliest);
            self.sup.spawn_replacement(id, self.seq, &mut self.alloc)
        } else {
            let tick = self.tick();
            self.sup.start_service(id, tick, &mut self.alloc)
        }
        .map_err(fb_err)?;
        self.serial.push("FOS_SVC_START");
        if id == self.route.service_id() {
            let starting = self.sup.service_slot(id).ok_or("missing starting slot")?;
            self.route.start(&starting, region).map_err(fb_err)?;
            if self.route.serving().is_some() {
                return Err("route ready before supervisor".into());
            }
        }
        let tick = self.tick();
        self.sup
            .signal_ready(id, tick, &mut self.alloc)
            .map_err(fb_err)?;
        let ready = self.sup.service_slot(id).ok_or("service slot")?;
        let service = FbService {
            name,
            id,
            slot,
            region,
            generation: ready.start_count,
        };
        self.require_ready(service)?;
        if id == self.route.service_id() {
            self.route.ready(&ready).map_err(fb_err)?;
            if self.route.serving() != Some(service.instance()) {
                return Err("route and funded service disagree".into());
            }
        }
        self.lifecycle(service, AuditEventKind::ServiceReady)?;
        self.serial.push(if restart.is_some() {
            "FOS_SVC_RESTART"
        } else {
            "FOS_SVC_READY"
        });
        Ok(service)
    }

    fn close_region(&mut self, owner: FbService) -> Result<(), String> {
        let r = owner.region;
        if self.ipc.region_guest_count(r) != 0 {
            return Err("live IPC guest at close".into());
        }
        for op in [
            RegionOp::Cancel(r),
            RegionOp::Drain(r),
            RegionOp::Finalize(r),
            RegionOp::Close(r),
        ] {
            self.regions.step(op, &mut self.alloc).map_err(fb_err)?;
        }
        if self.account(r)?.phase != RegionPhase::Closed {
            return Err("child region survived close".into());
        }
        Ok(())
    }

    fn volume(&mut self, owner: Option<FbService>) -> Result<VolumeCapability, String> {
        let writer = owner.map(|s| s.region as u64);
        if let Some(region) = writer {
            // A complete round plus one deliberately premature probe in the leak control.
            self.disk
                .register_region_budget(region, 2 * Self::BLOCKS as u64 + 2, &mut self.alloc)
                .map_err(fb_err)?;
        }
        let rights = if writer.is_some() {
            VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH
        } else {
            0
        };
        self.disk
            .mint_or_replace_volume(0, Self::START, 16, rights, writer, &mut self.alloc)
            .map_err(fb_err)
    }

    fn sqe(volume: VolumeCapability, op: BlockOp, lba: u64, tag: u64) -> BlockSqe {
        BlockSqe {
            op,
            flags: 0,
            priority: IoPriority::Normal,
            volume_slot: volume.slot_index,
            volume_gen: volume.volume_gen,
            lba,
            blocks: u32::from(op != BlockOp::Flush),
            region_id: volume.writer_owner_id.unwrap_or_default(),
            trace_id: tag,
            user_data: tag,
        }
    }

    // The independent cut must bypass the live volume's read-after-write forwarding.
    fn disk_cut(&self, frontier: u64) -> Result<String, String> {
        let mut raw = [0; 512];
        for (i, dest) in raw
            .as_chunks_mut::<SIM_BLOCK_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            *dest = self
                .disk
                .read_raw_block(Self::START + i as u64)
                .map_err(fb_err)?;
        }
        let file = fb_decode_file_blocks(&raw);
        let present = file.is_some();
        let (boot, generation, body) = file.unwrap_or_default();
        Ok(format!(
            r#"{{"boot_id":{},"owner_generation":{generation},"sync_frontier":{frontier},"file_present":{present},"file_len":{},"file_sha256":"{}"}}"#,
            fb_json_escape(&boot),
            body.len(),
            fb_sha256_hex(&body)
        ))
    }

    fn persist(
        &mut self,
        owner: FbService,
        volume: VolumeCapability,
        received: &[u8],
    ) -> Result<(u64, u64, String, Vec<u8>), String> {
        if volume.writer_owner_id != Some(owner.region as u64) {
            return Err("wrong volume owner".into());
        }
        let encoded = fb_encode_file_blocks(self.boot, owner.generation, received)?;
        let tag = volume.volume_gen * 100;
        let mut transfers = [0; Self::BLOCKS];
        let (blocks, []) = encoded.as_chunks::<SIM_BLOCK_BYTES>() else {
            return Err("unaligned block record".into());
        };
        for (i, (transfer, &block)) in transfers.iter_mut().zip(blocks).enumerate() {
            let sqe = Self::sqe(volume, BlockOp::Write, i as u64, tag + i as u64);
            let (Some(tid), Some(cqe)) = self
                .disk
                .submit_write_block(0, sqe, block, true, false, &mut self.alloc)
                .map_err(fb_err)?
            else {
                return Err("write not admitted for delayed persistence".into());
            };
            if cqe.status != BlockStatus::Ok
                || cqe.user_data != sqe.user_data
                || cqe.bytes_transferred as usize != block.len()
            {
                return Err(format!("write completion {cqe:?}"));
            }
            *transfer = tid;
        }
        let write = self.tick();
        let flush = Self::sqe(volume, BlockOp::Flush, 0, tag + 90);
        let before = self.disk.completions().len();
        if self
            .disk
            .submit_flush(0, flush, &mut self.alloc)
            .map_err(fb_err)?
            .is_some()
        {
            return Err("flush escaped pending transfers".into());
        }
        // Preserve the faulty cut before any confirmation. The late drain below
        // cannot make the prematurely observed media contain these bytes.
        let early = self.fault == "skipped-durable-write" && owner.generation == 1;
        let early_cut = if early {
            let observed = self.tick();
            Some(self.disk_cut(observed)?)
        } else {
            None
        };
        for (i, tid) in transfers.into_iter().enumerate() {
            let released = self
                .disk
                .confirm_shard_persistence(tid, &mut self.alloc)
                .map_err(fb_err)?;
            if released != usize::from(i + 1 == Self::BLOCKS) {
                return Err("missing or premature flush completion".into());
            }
        }
        let Some([cqe]) = self.disk.completions().get(before..) else {
            return Err("ambiguous flush completion".into());
        };
        if cqe.status != BlockStatus::Ok || cqe.user_data != flush.user_data {
            return Err(format!("flush completion {cqe:?}"));
        }
        let frontier = self.tick();
        self.serial.push("FOS_FS_SYNC_OK");
        let cut = match early_cut {
            Some(cut) => cut,
            None => self.disk_cut(frontier)?,
        };
        let mut live = [0; 512];
        for (i, dest) in live
            .as_chunks_mut::<SIM_BLOCK_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            let sqe = Self::sqe(volume, BlockOp::Read, i as u64, tag + 20 + i as u64);
            let cqe = self
                .disk
                .submit_read(0, sqe, dest, &mut self.alloc)
                .map_err(fb_err)?;
            if cqe.status != BlockStatus::Ok
                || cqe.user_data != sqe.user_data
                || cqe.bytes_transferred as usize != dest.len()
            {
                return Err(format!("reopen completion {cqe:?}"));
            }
        }
        let (boot, generation, reply) = fb_decode_file_blocks(&live).ok_or("reopen decode")?;
        if boot != self.boot || generation != owner.generation || reply != received {
            return Err("reopened file does not belong to this call".into());
        }
        Ok((write, frontier, cut, reply))
    }

    fn echo(
        &mut self,
        peer: SockAddrIn,
        reply: &[u8],
    ) -> Result<(u64, u64, usize, String), String> {
        let mut socket = GraftStreamSocket::new(3);
        socket.connect(peer).map_err(fb_err)?;
        let sent = socket.sys_send(reply, &mut self.alloc).map_err(fb_err)?;
        socket.sys_shutdown(SHUT_WR).map_err(fb_err)?;
        let tx = self.tick();
        // Reflect only bytes that made it into the socket's transmit buffer.
        let observed = socket.tx_bytes().to_vec();
        let rx = self.tick();
        self.echoes += 1;
        for part in observed.chunks(13) {
            socket
                .peer_deliver_chunk(part, &mut self.alloc)
                .map_err(fb_err)?;
        }
        socket.peer_send_fin().map_err(fb_err)?;
        let mut buf = [0; 7];
        let mut offset = 0;
        loop {
            let n = socket.sys_recv(&mut buf).map_err(fb_err)?;
            if n == 0 {
                break;
            }
            if buf
                .get(..n)
                .is_none_or(|chunk| reply.get(offset..offset + n) != Some(chunk))
            {
                return Err("unexpected echo bytes".into());
            }
            offset += n;
        }
        socket.verify_invariants().map_err(fb_err)?;
        if offset != reply.len() || sent != reply.len() {
            return Err("short echo".into());
        }
        self.serial.push("FOS_NET_ECHO_OK");
        Ok((tx, rx, observed.len(), fb_sha256_hex(&observed)))
    }

    fn round(
        &mut self,
        client: FbService,
        caller: ThreadId,
        owner: FbService,
        volume: VolumeCapability,
        nonce: &str,
        predecessor: Option<FbService>,
    ) -> Result<FbRound, String> {
        self.require_ready(client)?;
        self.require_ready(owner)?;
        let generation = owner.generation;
        let peer = SockAddrIn::from_host([127, 0, 0, 1], 8080);
        let issued = self.tick();
        let challenge = format!(
            "FOS-G1-CHALLENGE|boot={}|round={generation}|nonce={nonce}\n",
            self.boot
        );
        let served = if self.fault == "stale-peer-response" && generation == 1 {
            b"STALE-PRECOMPUTED-HTTP-RESPONSE\n".as_slice()
        } else {
            challenge.as_bytes()
        };
        let get = format!(
            "GET /challenge?r={generation}&n={nonce} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n"
        );
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            served.len()
        );
        let (h1, h2) = header.as_bytes().split_at(15);
        let (b1, b2) = served.split_at(served.len() / 2);
        let (http, body) =
            run_busybox_http_fetch(peer, get.as_bytes(), &[h1, h2, b1, b2], &mut self.alloc)
                .map_err(fb_err)?;
        let boot = fb_json_escape(self.boot);
        let nonce = fb_json_escape(nonce);
        let http_peer = format!(
            r#""boot_id":{boot},"service_generation":{generation},"nonce":{nonce},"issued_seq":{issued},"http_status":200,"http_sent_len":{},"http_sent_sha256":"{}""#,
            served.len(),
            fb_sha256_hex(served)
        );
        let http_client = format!(
            r#""boot_id":{boot},"owner_generation":{generation},"nonce":{nonce},"http_status":{},"http_received_len":{},"http_received_sha256":"{}""#,
            http.status_code,
            body.len(),
            fb_sha256_hex(body.as_slice())
        );
        if http.exit_status != 0
            || http.status_code != 200
            || body.as_slice() != challenge.as_bytes()
        {
            // Retain the HTTP disagreement, but never dispatch a stale challenge.
            return Ok(FbRound {
                peer: format!("{{{http_peer}}}"),
                client: format!("{{{http_client}}}"),
                cut: self.disk_cut(0)?,
                frontier: 0,
                receipt: None,
            });
        }
        self.serial.push("FOS_REQ_HTTP_OK");
        let mut config = thread_cfg(
            2,
            owner.region,
            0,
            10,
            2,
            16,
            100,
            Some(default_dispatcher(owner.slot, 0xA000 + owner.slot, 4)),
        );
        config.principal.generation = u64::from(generation);
        let server = self
            .ipc
            .spawn_thread(config, &mut self.alloc)
            .map_err(fb_err)?;
        let (send, receive) = self
            .ipc
            .create_channel(caller, server, 1, 512, 0, &mut self.alloc)
            .map_err(fb_err)?;
        let run = owner.instance();
        self.route.pause(run, true).map_err(fb_err)?;
        let pending = self.route.submit(client.region).map_err(fb_err)?;
        let (call, path) = self
            .ipc
            .channel_call(send, body.as_slice(), &[], DEADLINE_NEVER, &mut self.alloc)
            .map_err(fb_err)?;
        if self.route.receive(run, pending) != Err(RouteError::Paused)
            || self.route.waiting() != Some(pending)
            || self.ipc.call_terminal(call).map_err(fb_err)?.is_some()
        {
            return Err("delivery while the service was paused".into());
        }
        self.route.pause(run, false).map_err(fb_err)?;
        if let Some(old) = predecessor
            && self.route.receive(old.instance(), pending) != Err(RouteError::StaleInstance)
        {
            return Err("retired instance could take a fresh request".into());
        }
        self.route.receive(run, pending).map_err(fb_err)?;
        let msg = self
            .ipc
            .channel_receive(receive, &mut self.alloc)
            .map_err(fb_err)?
            .ok_or("missing service request")?;
        let token = msg.reply_token.ok_or("call without reply token")?;
        if !matches!(path, DispatchPath::QueuedFallback { caller: id, .. } if id == caller)
            || msg.call_id != Some(call)
            || token.call_id != call
            || msg.meta.sender_region != client.region
            || msg.payload.as_slice() != body.as_slice()
            || self
                .ipc
                .channel_receive(receive, &mut self.alloc)
                .map_err(fb_err)?
                .is_some()
        {
            return Err("misdirected or repeated request".into());
        }
        let request = fb_sha256_hex(msg.payload.as_slice());
        let received = self.dispatch(owner, "service_receive", &request)?;
        let activation = self
            .ipc
            .adopt_received_message(server, &msg, &mut self.alloc)
            .map_err(fb_err)?;
        let cookie = self
            .ipc
            .cx_exit_suspend(server, activation)
            .map_err(fb_err)?;
        self.route.pause(run, true).map_err(fb_err)?;
        // A client cannot manufacture its own success while the server is parked.
        if self.route.dispatch(run, pending) != Err(RouteError::Paused)
            || self.route.reply(run, pending) != Err(RouteError::Paused)
            || self
                .ipc
                .channel_reply(caller, token, body.as_slice(), &[], &mut self.alloc)
                != Err(ChannelError::ReplyTokenNotOwned)
            || self.ipc.call_terminal(call).map_err(fb_err)?.is_some()
            || self.ipc.region_guest_count(client.region) != 0
            || self
                .ipc
                .current_activation(server)
                .map_err(fb_err)?
                .is_some()
        {
            return Err("premature reply or surviving donation".into());
        }
        let held = self.tick();
        let resumed = self
            .ipc
            .cx_enter_activation(server, activation, &mut self.alloc)
            .map_err(fb_err)?;
        if resumed == cookie || self.ipc.region_guest_count(client.region) != 1 {
            return Err("activation did not resume exclusively".into());
        }
        self.route.pause(run, false).map_err(fb_err)?;
        let entered = self.tick();
        self.ipc
            .charge_work(server, 6, 1, &mut self.alloc)
            .map_err(fb_err)?;
        let charge = self.ipc.charges().last().ok_or("missing adopted charge")?;
        if charge.actor != server
            || charge.payer != caller
            || charge.payer_region != client.region
            || charge.call_id != Some(call)
        {
            return Err("charge attributed outside the call".into());
        }
        self.regions
            .step(
                RegionOp::Spend(charge.payer_region, charge.cost),
                &mut self.alloc,
            )
            .map_err(fb_err)?;
        self.route.dispatch(run, pending).map_err(fb_err)?;
        let (write, frontier, cut, reply) = self.persist(owner, volume, msg.payload.as_slice())?;
        let reopen = self.tick();
        let client_io = format!(
            r#"{http_client},"write_seq":{write},"sync_frontier":{frontier},"reopen_seq":{reopen},"suspended_seq":{held},"resumed_seq":{entered}"#
        );

        if self.fault == "crash-before-reply" && generation == 1 {
            self.ipc
                .cx_exit_suspend(server, activation)
                .map_err(fb_err)?;
            self.route.pause(run, true).map_err(fb_err)?;
            let parked = self.tick();
            let tick = self.tick();
            let slot = self
                .sup
                .fault_service(owner.id, tick, &mut self.alloc)
                .map_err(fb_err)?;
            self.lifecycle(owner, AuditEventKind::ServiceFault)?;
            self.serial.push("FOS_SVC_STOP");
            // IPC failed, but the device may already have done the work.
            let ends = self.route.stop(run).map_err(fb_err)?;
            let expected = Ended {
                id: pending,
                client: client.region,
                end: RequestEnd::Uncertain,
            };
            let settled = self.ipc.close_endpoint(receive, true).map_err(fb_err)?;
            if slot != owner.slot
                || !ends.into_iter().flatten().eq([expected])
                || self.route.reply(run, pending) != Err(RouteError::NotReady)
                || settled != 1
                || self.ipc.call_terminal(call).map_err(fb_err)?
                    != Some(&CallTerminal::ServerPanicked)
                || self
                    .ipc
                    .cx_enter_activation(server, activation, &mut self.alloc)
                    != Err(ChannelError::ActivationFenced)
                || self
                    .ipc
                    .channel_reply(server, token, &reply, &[], &mut self.alloc)
                    != Err(ChannelError::StaleToken)
                || self.ipc.call_decision_count(call).map_err(fb_err)? != 1
                || self.ipc.region_guest_count(client.region) != 0
            {
                return Err("suspended call survived peer crash".into());
            }
            self.ipc.close_endpoint(send, false).map_err(fb_err)?;
            return Ok(FbRound {
                peer: format!(r#"{{{http_peer},"echo_packets":{}}}"#, self.echoes),
                client: format!(
                    r#"{{{client_io},"parked_seq":{parked},"terminal":"ServerPanicked","decisions":{settled}}}"#
                ),
                cut,
                frontier,
                receipt: None,
            });
        }

        self.require_ready(owner)?;
        if self.route.reply(run, pending).map_err(fb_err)? != client.region {
            return Err("wrong reply destination".into());
        }
        self.ipc
            .channel_reply(server, token, &reply, &[], &mut self.alloc)
            .map_err(fb_err)?;
        let sent = self.dispatch(owner, "service_send", &request)?;
        let Some(CallTerminal::Replied { payload, handles }) =
            self.ipc.call_terminal(call).map_err(fb_err)?
        else {
            return Err("no reply to echo".into());
        };
        if !handles.is_empty()
            || self.ipc.call_decision_count(call).map_err(fb_err)? != 1
            || self.ipc.region_guest_count(client.region) != 0
        {
            return Err("reply did not settle exactly one call".into());
        }
        let delivered = payload.as_slice().to_vec();
        let (tx, rx, echo_len, echo_sha) = self.echo(peer, &delivered)?;
        let witness = format!(
            r#"{{"service":"{}","generation":{generation},"boot_id":{boot},"region_id":{},"request_id":"{}","receive_seq":{received},"send_seq":{sent}}}"#,
            owner.name,
            owner.region,
            fb_sha256_hex(&delivered)
        );
        Ok(FbRound {
            peer: format!(
                r#"{{{http_peer},"echo_packets":1,"echo_received_len":{echo_len},"echo_received_sha256":"{echo_sha}","echo_rx_seq":{rx}}}"#
            ),
            client: format!(
                r#"{{{client_io},"echo_tx_seq":{tx},"echo_sent_len":{},"echo_sent_sha256":"{}","send_witness":{witness}}}"#,
                delivered.len(),
                fb_sha256_hex(&delivered)
            ),
            cut,
            frontier,
            receipt: Some(FbReceipt {
                request,
                call,
                token,
                server,
                endpoints: (send, receive),
            }),
        })
    }

    fn retire_call(&mut self, receipt: &FbReceipt, crashed: bool) -> Result<(), String> {
        let (send, receive) = receipt.endpoints;
        let expected = if crashed {
            ChannelError::ServerPanicked
        } else {
            ChannelError::PeerClosed
        };
        if self.ipc.close_endpoint(receive, crashed).map_err(fb_err)? != 0
            || self
                .ipc
                .channel_call(send, b"late", &[], DEADLINE_NEVER, &mut self.alloc)
                != Err(expected)
            || self.ipc.close_endpoint(send, false).map_err(fb_err)? != 0
            || self
                .ipc
                .channel_reply(receipt.server, receipt.token, b"late", &[], &mut self.alloc)
                != Err(ChannelError::StaleToken)
        {
            return Err("retired IPC authority remained usable".into());
        }
        Ok(())
    }

    fn probe_retired(
        &mut self,
        handle: HandleValue,
        volume: VolumeCapability,
    ) -> Result<bool, String> {
        let stale = match self.regions.step(RegionOp::Read(handle), &mut self.alloc) {
            Err(RegionError::Stale) => true,
            Ok(RegionReply::Value(_)) => false,
            other => return Err(format!("unexpected handle probe: {other:?}")),
        };
        let probe = Self::sqe(volume, BlockOp::Write, 10, 999);
        let (tid, cqe) = self
            .disk
            .submit_write_block(
                0,
                probe,
                [0xEE; SIM_BLOCK_BYTES],
                false,
                false,
                &mut self.alloc,
            )
            .map_err(fb_err)?;
        let denied = match (tid, cqe.map(|c| c.status)) {
            (None, Some(BlockStatus::Denied)) => true,
            (Some(_), Some(BlockStatus::Ok)) => false,
            other => return Err(format!("unexpected volume probe: {other:?}")),
        };
        Ok(stale && denied)
    }

    fn close_predecessor(&mut self, old: FbService) -> Result<u64, String> {
        self.volume(None)?;
        self.close_region(old)?;
        let tick = self.tick();
        let earliest = self
            .sup
            .complete_region_closure(old.id, old.slot, tick, &mut self.alloc)
            .map_err(fb_err)?;
        self.lifecycle(old, AuditEventKind::RegionClosed)?;
        self.route
            .closed(&self.sup.service_slot(old.id).ok_or("closed slot")?)
            .map_err(fb_err)?;
        Ok(earliest)
    }

    fn stop_after_calls(&mut self, owner: FbService) -> Result<(), String> {
        let ends = self.route.stop(owner.instance()).map_err(fb_err)?;
        if ends.iter().any(Option::is_some) {
            return Err("unexpected outstanding route request".into());
        }
        Ok(())
    }

    fn shutdown(&mut self, services: [FbService; 4]) -> Result<u64, String> {
        let [client, _, writer, _] = services;
        let spent = self.account(client.region)?.spent;
        let billed: u64 = self.ipc.charges().iter().map(|c| c.cost).sum();
        if spent != billed {
            return Err("client and IPC accounting disagree".into());
        }
        self.volume(None)?;
        for service in services {
            let slot = self.sup.service_slot(service.id).ok_or("shutdown slot")?;
            if slot.state == ServiceLifecycle::Draining {
                self.close_predecessor(service)?;
            } else {
                self.require_ready(service)?;
                if service.id == self.route.service_id() {
                    self.stop_after_calls(service)?;
                }
                self.close_region(service)?;
                let tick = self.tick();
                self.sup
                    .stop_service(service.id, tick, &mut self.alloc)
                    .map_err(fb_err)?;
                if service.id == self.route.service_id() {
                    let stopped = self.sup.service_slot(service.id).ok_or("stopped slot")?;
                    self.route.closed(&stopped).map_err(fb_err)?;
                }
            }
            if self
                .sup
                .service_slot(service.id)
                .is_none_or(|s| s.active_instances != 0 || s.active_region_id != 0)
            {
                return Err("service remained active at shutdown".into());
            }
        }
        self.ipc.verify_invariants().map_err(fb_err)?;
        self.regions.verify_invariants().map_err(fb_err)?;
        self.disk.verify_invariants().map_err(fb_err)?;
        self.sup.verify_invariants().map_err(fb_err)?;
        let census = self.regions.census();
        let root = self.account(ROOT_REGION)?;
        if self.route.open_requests() != 0
            || self.route.serving().is_some()
            || self.route.lost_events() != 0
            || census.live_regions != 1
            || census.active_guests != 0
            || census.live_handles != 0
            || census.reserved_obligations != 0
            || census.leaked_obligations != 0
            || !self.ipc.leaks().is_empty()
            || self.ipc.region_guest_count(client.region) != 0
            || root.free.checked_add(spent) != Some(root.grant.cost)
            || self.sup.drain_to_serial_sink() != self.sup.audit_ring().len()
        {
            return Err(format!("unclean First Breath teardown: {census:?}"));
        }
        self.serial.push("FOS_TEARDOWN_OK");
        self.tick();
        self.record(
            FbService {
                id: 0,
                name: "init",
                generation: writer.generation,
                slot: 0,
                region: ROOT_REGION,
            },
            "teardown_clean",
            None,
        );
        Ok(billed)
    }

    fn print(&self, arch: &str, report: &str) {
        let tree = fb_json_escape(
            &env::var("RCH_BUILD_SOURCE").unwrap_or_else(|_| "simulated-local".into()),
        );
        let boot = fb_json_escape(self.boot);
        let granule = self.regions.page_size();
        let capacity = Self::CAPACITY;
        let first = self.audit.first().map_or(0, |row| row.0);
        let last = self.audit.last().map_or(0, |row| row.0);
        let dropped = self.dropped;
        let gap = dropped != 0;
        let truncated = gap && self.audit.len() == capacity;
        let rows = self
            .audit
            .iter()
            .map(|row| row.1.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let serial = self
            .serial
            .iter()
            .map(|code| fb_json_escape(code))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            r#"{{"manifest":{{"tree":{tree},"run":"simulated","embedding":"Simulated","architecture":"{arch}","boot_id":{boot},"granule":{granule},"launch_route":"simulated-supervised-init"}},"audit_meta":{{"capacity":{capacity},"first_seq":{first},"last_seq":{last},"gap_detected":{gap},"truncated":{truncated},"dropped_events":{dropped}}},"audit_ring":[{rows}],"serial_lines":[{serial}],{report}}}"#
        );
    }
}

/// Simulated First Breath (fos-gmu0o.2). Each generation owns a separate
/// endpoint and funded child, with a single caller spanning the restart.
fn cmd_first_breath(argv: &[String]) -> Result<(), String> {
    let mut boot_id = String::new();
    let mut nonce1 = String::new();
    let mut nonce2 = String::new();
    let mut granule: u32 = PAGE_SIZE as u32;
    let mut arch = String::from("x86_64");
    let mut fault = String::from("none");

    let mut args = argv.iter();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(flag) = args.next() {
        let flag = flag.as_str();
        if !seen.insert(flag) {
            return Err(format!("repeated first-breath flag {flag}"));
        }
        let next = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag {
            "--boot-id" => boot_id = next.clone(),
            "--nonce-1" => nonce1 = next.clone(),
            "--nonce-2" => nonce2 = next.clone(),
            "--granule" => {
                granule = next
                    .parse::<u32>()
                    .map_err(|_| format!("invalid granule `{next}`"))?;
            }
            "--arch" => arch = next.clone(),
            "--fault" => fault = next.clone(),
            other => return Err(format!("unknown first-breath flag `{other}`")),
        }
    }
    if boot_id.is_empty() || nonce1.is_empty() || nonce2.is_empty() {
        return Err("first-breath requires --boot-id, --nonce-1, and --nonce-2".into());
    }
    if nonce1 == nonce2
        || [&boot_id, &nonce1, &nonce2].iter().any(|s| {
            s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    {
        return Err("expected distinct nonces and bounded boot and challenge identifiers".into());
    }
    if !((matches!(arch.as_str(), "x86_64" | "aarch64") && granule == PAGE_SIZE_4K as u32)
        || (arch.as_str() == "aarch64" && granule == PAGE_SIZE_16K as u32))
    {
        return Err(format!("unsupported First Breath profile {arch}/{granule}"));
    }
    if !matches!(
        fault.as_str(),
        "none"
            | "stale-peer-response"
            | "skipped-durable-write"
            | "retired-handle-leak"
            | "crash-before-reply"
            | "lost-send-observation"
    ) {
        return Err(format!("unsupported fault {fault}"));
    }

    let mut alloc = AllocBudget::unlimited();

    // 1. Real InitSupervisor (`RTM.07`): register manifests & boot in topological order.
    let mut sup = InitSupervisor::new(0x0F, 0xF1B0_0001, Some(1), 32, 8);
    let specs: &[(u64, &[u8], u64, &[u64])] = &[
        (1, b"blockd", 0x01, &[]),
        (2, b"ffsd", 0x02, &[1]),
        (3, b"netd", 0x04, &[1]),
        (4, b"client", 0x08, &[2, 3]),
    ];
    for &(sid, tag, rights, reqs) in specs {
        let m = ServiceManifest::new(
            sid,
            tag,
            rights,
            reqs,
            &[],
            RestartPolicy::Permanent,
            3,
            10_000,
            10,
            100,
            true,
            true,
        )
        .map_err(|e| format!("manifest {sid}: {e:?}"))?;
        sup.register_manifest(m, &mut alloc)
            .map_err(|e| format!("register {sid}: {e:?}"))?;
    }
    let planned = sup
        .validate_and_plan_boot_order(&mut alloc)
        .map_err(|e| format!("boot order: {e:?}"))?;
    if planned != 4 || sup.topo_order() != [1, 2, 3, 4] {
        return Err("unexpected topological boot order".into());
    }
    let regions = RegionRuntime::new_cost(64, granule, &mut alloc).map_err(fb_err)?;
    let disk = BlockDeviceRuntime::try_new(1, 1, 32, 2, &mut alloc).map_err(fb_err)?;
    let route = ServiceRoute::new(2, &mut alloc).map_err(fb_err)?;
    let mut lab = FbLab {
        boot: &boot_id,
        fault: &fault,
        alloc,
        sup,
        route,
        regions,
        disk,
        ipc: IpcRuntime::new(1),
        seq: 0,
        audit: Vec::with_capacity(FbLab::CAPACITY),
        serial: vec!["FOS_BOOT_OK", "FOS_INIT_READY"],
        dropped: 0,
        echoes: 0,
    };
    let block = lab.start(1, "blockd", None)?;
    let old = lab.start(2, "ffsd", None)?;
    let net = lab.start(3, "netd", None)?;
    let client = lab.start(4, "client", None)?;
    let caller = lab
        .ipc
        .spawn_thread(
            thread_cfg(4, client.region, 0, 10, 5, 16, 100, None),
            &mut lab.alloc,
        )
        .map_err(fb_err)?;
    let handle = match lab
        .regions
        .step(RegionOp::Create(old.region, 1), &mut lab.alloc)
    {
        Ok(RegionReply::Handle(h)) => h,
        other => return Err(format!("create old service handle: {other:?}")),
    };
    let first_volume = lab.volume(Some(old))?;
    let before_dispatch = lab.ipc.dispatch_trace().len();
    let first = lab.round(client, caller, old, first_volume, &nonce1, None)?;
    let Some(receipt) = first.receipt else {
        // A stop without a replacement still has a real predecessor. Keep
        // that binding so the judge can join the receive to its owner.
        let stop = lab
            .sup
            .audit_ring()
            .iter()
            .find(|event| {
                event.service_id == old.id && event.event_kind == AuditEventKind::ServiceFault
            })
            .map_or_else(String::new, |event| {
                format!(
                    r#","restart":{{"service":"{}","old_region_id":{},"stop_seq":{}}}"#,
                    old.name, old.region, event.tick
                )
            });
        let charge = lab.shutdown([client, net, old, block])?;
        lab.print(&arch, &format!(
            r#""peer":{{"round1":{}}},"client":{{"total_charge":{charge},"round1":{}}},"disk_reader":{{"round1":{}}}{stop}"#,
            first.peer, first.client, first.cut
        ));
        return Ok(());
    };

    let stop = lab.tick();
    let stopped = lab
        .sup
        .fault_service(old.id, stop, &mut lab.alloc)
        .map_err(fb_err)?;
    if stopped != old.slot {
        return Err("fault stopped another service".into());
    }
    lab.lifecycle(old, AuditEventKind::ServiceFault)?;
    lab.stop_after_calls(old)?;
    if lab.route.submit(client.region) != Err(RouteError::NotReady) {
        return Err("request accepted during predecessor drain".into());
    }
    lab.serial.push("FOS_SVC_STOP");
    let prior_echoes = lab.echoes;
    lab.retire_call(&receipt, true)?;
    // The seeded leak deliberately probes before revocation. In both cases
    // fence and retire the predecessor before admitting another writer.
    let late = fault == "retired-handle-leak";
    let closed = if late {
        None
    } else {
        Some(lab.close_predecessor(old)?)
    };
    let refused = lab.probe_retired(handle, first_volume)?;
    let probe = lab.tick();
    let error = if refused {
        lab.record(old, "retired_handle_refused", None);
        lab.serial.push("FOS_HANDLE_REFUSED");
        "REVOKED_AUTHORITY"
    } else {
        "OK_LEAKED"
    };
    let stopped_cut = lab.disk_cut(first.frontier)?;
    let post_packets = lab.echoes - prior_echoes;
    let earliest = match closed {
        Some(tick) => tick,
        None => lab.close_predecessor(old)?,
    };
    let predecessor_closed = lab.account(old.region)?.phase == RegionPhase::Closed
        && lab
            .sup
            .service_slot(old.id)
            .is_some_and(|s| s.state == ServiceLifecycle::Closed);
    if !predecessor_closed {
        return Err("old generation still live".into());
    }
    let new = lab.start(old.id, old.name, Some(earliest))?;
    let ready = lab.seq;
    let max_instances = lab
        .sup
        .service_slot(new.id)
        .ok_or("restart slot")?
        .max_concurrent_instances;
    let second_volume = lab.volume(Some(new))?;
    if old.region == new.region
        || old.slot == new.slot
        || first_volume.volume_gen == second_volume.volume_gen
    {
        return Err("replacement reused old authority".into());
    }
    // Count actual dispatches across the stop, separately from the single
    // terminal decision. A replay could have its own well-paired call.
    let dispatches = lab.ipc.dispatch_trace().len() - before_dispatch;
    let second = lab.round(client, caller, new, second_volume, &nonce2, Some(old))?;
    let second_receipt = second.receipt.ok_or("incomplete second call")?;
    lab.retire_call(&second_receipt, false)?;
    let preserved = matches!(
        lab.ipc.call_terminal(receipt.call).map_err(fb_err)?,
        Some(CallTerminal::Replied { payload, .. }) if fb_sha256_hex(payload.as_slice()) == receipt.request
    );
    if lab.ipc.call_decision_count(receipt.call).map_err(fb_err)? != 1 {
        return Err("old call had more than one decision".into());
    }
    let resubmitted = dispatches != 1
        || lab.ipc.dispatch_trace().len() - before_dispatch != 2
        || receipt.request == second_receipt.request
        || receipt.call == second_receipt.call;
    let surviving = u8::from(!lab.probe_retired(handle, first_volume)?);
    let charge = lab.shutdown([client, net, new, block])?;
    let leaked = lab.regions.census().leaked_obligations;
    let peer = format!(
        r#"{{"round1":{},"post_stop":{{"packets_received":{post_packets}}},"round2":{}}}"#,
        first.peer, second.peer
    );
    let disk = format!(
        r#"{{"round1":{},"post_stop":{stopped_cut},"round2":{}}}"#,
        first.cut, second.cut
    );
    let client = format!(
        r#"{{"total_charge":{charge},"teardown":"clean","leaked_obligations":{leaked},"surviving_gen1_handles":{surviving},"round1":{},"round2":{}}}"#,
        first.client, second.client
    );
    let restart = format!(
        r#"{{"service":"{}","stop_seq":{stop},"old_region_id":{},"new_region_id":{},"new_generation":{},"predecessor_closed":{predecessor_closed},"max_concurrent_instances":{max_instances},"restart_ready_seq":{ready},"retired_probe":{{"seq":{probe},"handle_generation":{},"refused":{refused},"error_code":"{error}"}},"pending_outcome":{{"id":"{}","preserved":{preserved},"silent_resubmit":{resubmitted},"dispatch_count":{dispatches}}}}}"#,
        new.name, old.region, new.region, new.generation, old.generation, receipt.request
    );
    lab.print(
        &arch,
        &format!(r#""peer":{peer},"disk_reader":{disk},"client":{client},"restart":{restart}"#),
    );
    Ok(())
}

/// Preserve the correlator's one JSON report and its three-state verdict.
fn first_breath_self_test() -> ExitCode {
    let result = env::current_exe().and_then(|exe| {
        std::process::Command::new("python3")
            .args([
                "-IB",
                "scripts/g1_first_breath_correlator.py",
                "--run-simulated-matrix",
                "--nucleus-bin",
            ])
            .arg(exe)
            .status()
    });
    match result {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) if status.code() == Some(2) => ExitCode::from(2),
        Ok(_) => ExitCode::FAILURE,
        Err(_) => {
            eprintln!(r#"{{"status":"did_not_run","reason":"could not start correlator"}}"#);
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("hand-worked") => cmd_hand_worked(),
        Some("scenario") => cmd_scenario(),
        Some("permit-matrix") => cmd_permit_matrix(),
        Some("nuc02") => match args.get(2).map(String::as_str) {
            Some(c) => nuc02_steps::run(c),
            None => Err(format!("usage: fos-nucleus-region nuc02 <{}>", nuc02_steps::CASES)),
        },
        Some("nuc13") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc13(c),
            None => Err("usage: fos-nucleus-region nuc13 <case>".into()),
        },
        Some("nuc07") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc07(c),
            None => Err("usage: fos-nucleus-region nuc07 <case>".into()),
        },
        Some("nuc08") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc08(c),
            None => Err("usage: fos-nucleus-region nuc08 <case>".into()),
        },
        Some("nuc17") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc17(c),
            None => Err("usage: fos-nucleus-region nuc17 <case>".into()),
        },
        Some("nuc11") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc11(c),
            None => Err("usage: fos-nucleus-region nuc11 <case>".into()),
        },
        Some("nuc20") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc20(c),
            None => Err("usage: fos-nucleus-region nuc20 <case>".into()),
        },
        Some("nuc12") => match args.get(2).map(String::as_str) {
            Some("explore") => nuc02_steps::run_steps("explore", |s| nuc12_explore(s, &args[3..])),
            Some(c) => cmd_nuc12(c),
            None => Err("usage: fos-nucleus-region nuc12 <case | explore OP...>".into()),
        },
        Some("sec02") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sec02(c),
            None => Err("usage: fos-nucleus-region sec02 <case>".into()),
        },
        Some("sto02") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sto02(c),
            None => Err("usage: fos-nucleus-region sto02 <case>".into()),
        },
        Some("nuc19") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc19(c),
            None => Err("usage: fos-nucleus-region nuc19 <case>".into()),
        },
        Some("nuc16") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc16(c),
            None => Err("usage: fos-nucleus-region nuc16 <case>".into()),
        },
        Some("sec04") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sec04(c),
            None => Err("usage: fos-nucleus-region sec04 <case>".into()),
        },
        Some("nuc09") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc09(c),
            None => Err("usage: fos-nucleus-region nuc09 <case>".into()),
        },
        Some("sec03") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sec03(c),
            None => Err("usage: fos-nucleus-region sec03 <case>".into()),
        },
        Some("sto03") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sto03(c),
            None => Err("usage: fos-nucleus-region sto03 <case>".into()),
        },
        Some("net01") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_net01(c),
            None => Err("usage: fos-nucleus-region net01 <case>".into()),
        },
        Some("gft02") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_gft02(c),
            None => Err("usage: fos-nucleus-region gft02 <case>".into()),
        },
        Some("sta01") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sta01(c),
            None => Err("usage: fos-nucleus-region sta01 <case>".into()),
        },
        Some("rtm07") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_rtm07(c),
            None => Err("usage: fos-nucleus-region rtm07 <case>".into()),
        },
        Some("sto01") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sto01(c),
            None => Err("usage: fos-nucleus-region sto01 <case>".into()),
        },
        Some("gft03") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_gft03(c),
            None => Err("usage: fos-nucleus-region gft03 <case>".into()),
        },
        Some("rtm01") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_rtm01(c),
            None => Err("usage: fos-nucleus-region rtm01 <case>".into()),
        },
        Some("net02") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_net02(c),
            None => Err("usage: fos-nucleus-region net02 <case>".into()),
        },
        Some("net03") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_net03(c),
            None => Err("usage: fos-nucleus-region net03 <case>".into()),
        },
        Some("sto04") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sto04(c),
            None => Err("usage: fos-nucleus-region sto04 <case>".into()),
        },
        Some("sto06") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sto06(c),
            None => Err("usage: fos-nucleus-region sto06 <case>".into()),
        },
        Some("drv01") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_drv01(c),
            None => Err("usage: fos-nucleus-region drv01 <case>".into()),
        },
        Some("sta03") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_sta03(c),
            None => Err("usage: fos-nucleus-region sta03 <case>".into()),
        },
        Some("agt04") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_agt04(c),
            None => Err("usage: fos-nucleus-region agt04 <case>".into()),
        },
        Some("agt06") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_agt06(c),
            None => Err("usage: fos-nucleus-region agt06 <case>".into()),
        },
        Some("agt05") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_agt05(c),
            None => Err("usage: fos-nucleus-region agt05 <case>".into()),
        },
        Some("gft07") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_gft07(c),
            None => Err("usage: fos-nucleus-region gft07 <case>".into()),
        },
        Some("first-breath") if args.get(2).is_some_and(|arg| arg == "--self-test") => {
            return first_breath_self_test();
        }
        Some("first-breath") => cmd_first_breath(&args[2..]),
        _ => Err(
            "usage: fos-nucleus-region <hand-worked|scenario|permit-matrix|nuc02|nuc13|nuc07|nuc08|nuc17|nuc11|nuc20|nuc12|sec02|sto02|nuc19|nuc16|sec04|nuc09|sec03|sto03|net01|gft02|sta01|rtm07|sto01|gft03|rtm01|net02|net03|sto04|sto06|drv01|sta03|agt04|agt06|agt05|gft07|first-breath>"
                .into(),
        ),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
