//! `RTM.07` (`fos-nfxov`): the loaded program as the client of a service that
//! `init` supervises. Each is a native program with its own region, handle
//! table, thread and place in Frame's window, and one waits while the other
//! runs.
//!
//! The client holds one endpoint, and the kernel keeps its other end. The
//! kernel hands a request on only to the run of the service that
//! [`ServiceRoute`] says is ready; otherwise the client hears `ERR:NOT_READY`
//! at once. A run is ready once the first thing it sends is [`READY`] and
//! `init` agrees. It reaches the console only for a request it took, once,
//! and its answer goes back to the client. When a run stops, the kernel
//! itself tells the client how each open request ended: `ERR:NOT_PERFORMED`
//! if the console never had it, `ERR:UNCERTAIN` if it may have. Nothing is
//! sent again: the client decides. A run that `init` suspends keeps the
//! request it took, and its thread waits in the call that would reach the
//! console, which is carried out only once the run is resumed.
//!
//! At entry the client finds its endpoint in RSI/X1. A run of the service
//! finds its request endpoint there, and its console endpoint in R8/X2.

use super::*;
use fos_nucleus_region::service_route::{
    Instance as RouteRun, ROUTE_REQUESTS, RequestEnd, RequestId, RouteError, RouteEvent,
    RouteEventKind, ServiceRoute,
};

/// The thread of each run of the service. The client's is [`LOADED_THREAD`].
const SERVICE_THREADS: [u64; 2] = [6, 7];
/// Where one program waits in Frame's window while the other runs.
const SLOT: usize = 0;
/// The client's endpoint. The kernel keeps the other end, `CLIENT_EP ^ 1`.
const CLIENT_EP: usize = 0;
/// How often the client gives way before a suspended run is resumed.
const SUSPENDED_YIELDS: u64 = 3;
/// What a run of the service sends first, on its request endpoint.
pub(super) const READY: &[u8] = b"READY";
const NOT_READY: &[u8] = b"ERR:NOT_READY";
const NOT_PERFORMED: &[u8] = b"ERR:NOT_PERFORMED";
const UNCERTAIN: &[u8] = b"ERR:UNCERTAIN";
/// Each program's grant: a loaded instance's calls in a third of its memory,
/// which is for entries, objects and subregions. The pair holds a few
/// entries and no subregion, and two must fit in Nucleus's heap at once.
const PAIR_GRANT: Budget = {
    let mut grant = LOADED_GRANT;
    grant.memory_guarantee = LOADED_MEMORY / 3;
    grant.memory_limit = LOADED_MEMORY / 3;
    grant
};
const PAIR: &str = "reason=loaded_pair";
const REGION: &str = "reason=loaded_region";
const SCHED: &str = "reason=loaded_schedule";

/// Prints one event of the route.
pub type RouteSink<'a> = dyn FnMut(&RouteEvent) -> Result<(), &'static str> + 'a;

/// What befalls the first run of the service (BOOT.CFG `service=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairFault {
    /// Nowhere: one run serves every request.
    None,
    /// When it asks to reach the console for the first request it took. The
    /// client hears that nothing was done, and a second run serves the rest.
    Received,
    /// Once the console has that request's bytes, before the run answers.
    /// The client hears that the outcome is uncertain.
    Dispatched,
    /// It is suspended when it asks to reach the console for the first
    /// request it took, and resumed after the client has given way
    /// [`SUSPENDED_YIELDS`] times. The client hears nothing meanwhile.
    Suspended,
}

impl PairFault {
    /// The runs of the service the boot funds.
    pub(super) const fn runs(self) -> u64 {
        match self {
            Self::None | Self::Suspended => 1,
            Self::Received | Self::Dispatched => 2,
        }
    }
}

/// The service beside the boot's loaded program, which is its client.
pub struct PairService<'a> {
    pub elf: &'a [u8],
    pub fault: PairFault,
    /// Prints `init`'s records, as for `supervise=restart`.
    pub supervision: &'a mut SupervisionSink<'a>,
    pub route: &'a mut RouteSink<'a>,
}

/// `FOS_ROUTE:<event> arch=<isa> attempt=<id> seq=<n> generation=<n>
/// region=<n|none> request=<n|none> ok`: metadata only, never a byte of a
/// request or its answer.
pub fn write_route_line(
    out: &mut dyn Write,
    arch: &str,
    attempt: &str,
    event: &RouteEvent,
) -> Result<(), &'static str> {
    const LINE: &str = "reason=loaded_line";
    let name = match event.kind {
        RouteEventKind::Start => "start",
        RouteEventKind::Ready => "ready",
        RouteEventKind::Pause => "pause",
        RouteEventKind::Resume => "resume",
        RouteEventKind::Submit => "submit",
        RouteEventKind::Receive => "receive",
        RouteEventKind::Dispatch => "dispatch",
        RouteEventKind::End(RequestEnd::Replied) => "replied",
        RouteEventKind::End(RequestEnd::NotPerformed) => "not_performed",
        RouteEventKind::End(RequestEnd::Uncertain) => "uncertain",
        RouteEventKind::Stop => "stop",
        RouteEventKind::Closed => "closed",
    };
    write!(
        out,
        "FOS_ROUTE:{name} arch={arch} attempt={attempt} seq={} generation={} region=",
        event.seq, event.generation
    )
    .map_err(|_| LINE)?;
    if event.region == ROOT_REGION {
        out.write_str("none")
    } else {
        write!(out, "{}", event.region)
    }
    .map_err(|_| LINE)?;
    match event.request {
        Some(id) => write!(out, " request={}", id.0),
        None => out.write_str(" request=none"),
    }
    .map_err(|_| LINE)?;
    writeln!(out, " ok").map_err(|_| LINE)
}

/// What the pair spent, for the boot's accounts: the client's `(spent,
/// refund)`, then each run's.
pub(super) struct PairRun {
    pub client: (u64, u64),
    pub runs: [Option<(u64, u64)>; 2],
}

/// One native program and what the kernel keeps for it.
struct Native {
    handles: UserHandles,
    /// The root's own handle to the object behind `handles.issued`.
    held: HandleValue,
    thread: u64,
    gateway: u64,
    space: Option<ProcessSpace>,
    dispatcher: GatewayDispatcher,
    calls: u64,
    /// The endpoint objects in its table, which die with its region.
    endpoints: [Option<HandleValue>; 2],
}

/// One run of the service.
struct Run {
    native: Native,
    route: RouteRun,
    /// Its request endpoint. The kernel keeps the other end.
    request: usize,
    /// Its console endpoint, which the kernel answers.
    console: usize,
    /// What it finds in RSI/X1 and R8/X2.
    entry: (u64, u64),
    started: bool,
    ready: bool,
    /// The request it took and has not answered.
    taken: Option<RequestId>,
    /// The console has that request's bytes.
    dispatched: bool,
    /// The call its thread waits in since it was suspended.
    held: Option<Call>,
    /// How often the client has given way since then.
    waited: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Live {
    Client,
    Service,
}

enum Call {
    /// The gateway admitted it, and the runner carries it out.
    Admitted {
        id: u16,
        argument: u64,
        mask: u64,
        args: [u64; 4],
    },
    /// The gateway answered it.
    Answered(u64, u64),
}

/// Run the boot's loaded program and the service beside it until the
/// program exits, then close every region they had.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn run_pair<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    evidence: &mut EvidenceRuntime,
    enter: &mut LoadedEntry<'_>,
    window: LoadedWindow,
    client_file: LoadedFile<'_>,
    isa: TargetIsa,
    pair: PairService<'_>,
    services: &mut I,
    idle: &mut dyn FnMut() -> Result<(), &'static str>,
    budget: &mut AllocBudget,
) -> Result<PairRun, &'static str> {
    let PairService {
        elf,
        fault,
        supervision,
        route: route_sink,
    } = pair;
    // No back-off: the client's own retries pace a restart. The restart
    // case shows the back-off over a real timer (`fos-u1uu5`).
    let mut boxed = LoadedSupervisor::boxed(elf, supervision, 0, budget)?;
    let supervisor = boxed.first_mut().ok_or(PAIR)?;
    let mut route = ServiceRoute::new(LOADED_SERVICE, budget).map_err(|_| PAIR)?;

    // The client, with its endpoint.
    let (handles, held) = grant_loaded(sched, MAILBOX_RIGHTS, PAIR_GRANT, budget)?;
    let mut ipc_box: Vec<LoadedIpcState> = Vec::new();
    let ipc = ensure_loaded_ipc(&mut ipc_box, handles.child, budget).map_err(|_| PAIR)?;
    let (user, kernel) = ipc
        .channels
        .create_channel(
            ipc.user_tid,
            ipc.svc_tid,
            ROUTE_REQUESTS,
            MAX_LOADED_IO,
            1,
            budget,
        )
        .map_err(|_| PAIR)?;
    ipc.endpoints[CLIENT_EP] = Some(user);
    ipc.endpoints[CLIENT_EP ^ 1] = Some(kernel);
    let client_ep = endpoint_object(sched, handles, CLIENT_EP, budget)?;
    spawn_native(sched, LOADED_THREAD, handles.child, budget)?;
    let next = dispatch(sched, budget)?;
    if !running(sched, LOADED_THREAD, handles.child, &next) {
        return Err(SCHED);
    }
    let composed = compose_loaded(client_file, isa, window, false, budget, [0; 16])?;
    let mut image = composed.image;
    image.initial_handle = encode_handle(client_ep).map_err(|_| PAIR)?;
    composed.stage(enter, None::<&mut I>, budget)?;
    drop(composed);
    let mut client = Native {
        handles,
        held,
        thread: LOADED_THREAD,
        gateway: image.gateway,
        space: None,
        dispatcher: GatewayDispatcher::new(),
        calls: 0,
        endpoints: [Some(client_ep), None],
    };
    let mut stop = enter(LoadedStep::Start(&image))?;

    let mut generation = 0;
    let mut run = Some(start_run(
        sched,
        supervisor,
        &mut route,
        &mut ipc_box,
        generation,
        idle,
        budget,
    )?);
    print_route(&mut route, route_sink)?;
    let mut ended: [Option<(u64, u64)>; 2] = [None; 2];
    let mut live = Live::Client;
    // Whether the stop the boot planned is behind it.
    let mut faulted = fault == PairFault::None;
    let outcome = (|| loop {
        let current = run.as_mut().ok_or(PAIR)?;
        // A resumed run is still in the call it was suspended in, which the
        // gateway admitted then.
        let held = match live {
            Live::Client => None,
            Live::Service => current.held.take(),
        };
        let program = match live {
            Live::Client => &mut client,
            Live::Service => &mut current.native,
        };
        let (handles, thread) = (program.handles, program.thread);
        let call = match held {
            Some(call) => call,
            None => admit(sched, evidence, program, stop, budget)?,
        };
        let (id, argument, mask, args) = match call {
            Call::Answered(value, status) => {
                stop = enter(LoadedStep::AfterCall(value, status))?;
                continue;
            }
            Call::Admitted {
                id,
                argument,
                mask,
                args,
            } => (id, argument, mask, args),
        };
        let to =
            |sched: &Scheduler<'_>, rights| endpoint_index(sched, handles.table, argument, rights);
        let stops = live == Live::Service
            && !faulted
            && match fault {
                PairFault::None => false,
                PairFault::Received | PairFault::Suspended => {
                    id == CHANNEL_SEND_ID
                        && current.taken.is_some()
                        && to(sched, Rights::WRITE) == Some(current.console)
                }
                PairFault::Dispatched => current.dispatched,
            };
        if stops && fault == PairFault::Suspended {
            faulted = true;
            route.pause(current.route, true).map_err(|_| PAIR)?;
        } else if stops {
            // The run stops at this call and never runs again: Frame
            // scrubs it where it is.
            faulted = true;
            let old = run.take().ok_or(PAIR)?;
            if enter(LoadedStep::Reap)? != LoadedStop::Retired {
                return Err(PAIR);
            }
            end_run(&mut route, &mut ipc_box, &old, client.handles.child, budget)?;
            print_route(&mut route, route_sink)?;
            supervisor.yielded(sched, true, budget)?;
            let child = old.native.handles.child;
            if sched.region_step(RegionOp::Cancel(child), budget) != Ok(RegionReply::Done)
                || sched.exit_current(0, budget, &NoopYield) != Ok(old.native.thread)
            {
                return Err(SCHED);
            }
            let next = dispatch(sched, budget)?;
            if !running(sched, client.thread, client.handles.child, &next) {
                return Err(SCHED);
            }
            ended[generation] = Some(close_native(sched, evidence, &old.native, true, budget)?);
            supervisor.closed(sched, child, budget)?;
            let slot = supervisor.init.service_slot(LOADED_SERVICE).ok_or(PAIR)?;
            route.closed(&slot).map_err(|_| PAIR)?;
            generation += 1;
            run = Some(start_run(
                sched,
                supervisor,
                &mut route,
                &mut ipc_box,
                generation,
                idle,
                budget,
            )?);
            print_route(&mut route, route_sink)?;
            // The client comes back where it gave way.
            if enter(LoadedStep::Swap { slot: SLOT })? != LoadedStop::MemoryOk(0) {
                return Err(PAIR);
            }
            live = Live::Client;
            stop = enter(LoadedStep::AfterYield)?;
            continue;
        }
        let answer = match (live, id) {
            (_, THREAD_YIELD_ID) => {
                if live == Live::Client && current.held.is_some() {
                    current.waited += 1;
                    if current.waited == SUSPENDED_YIELDS {
                        route.pause(current.route, false).map_err(|_| PAIR)?;
                        print_route(&mut route, route_sink)?;
                        sched
                            .wake_remote(current.native.thread, &NoopYield)
                            .map_err(|_| SCHED)?;
                    }
                }
                let next = sched
                    .yield_current(0, thread, budget, &NoopYield)
                    .map_err(|_| SCHED)?;
                if running(sched, thread, handles.child, &next) {
                    stop = enter(LoadedStep::AfterYield)?;
                    continue;
                }
                let (other, home, becomes) = match live {
                    Live::Client => (
                        current.native.thread,
                        current.native.handles.child,
                        Live::Service,
                    ),
                    Live::Service => (client.thread, client.handles.child, Live::Client),
                };
                if !running(sched, other, home, &next)
                    || enter(LoadedStep::Swap { slot: SLOT })? != LoadedStop::MemoryOk(0)
                {
                    return Err(SCHED);
                }
                live = becomes;
                stop = if live == Live::Service && !current.started {
                    let file = ProgramSource::Memory(elf).open(None::<&mut I>, budget)?;
                    let composed = compose_loaded(file, isa, window, false, budget, [0; 16])?;
                    let mut image = composed.image;
                    (image.initial_handle, image.service_handle) = current.entry;
                    current.native.gateway = image.gateway;
                    composed.stage(enter, None::<&mut I>, budget)?;
                    drop(composed);
                    let first = enter(LoadedStep::Start(&image))?;
                    current.started = true;
                    first
                } else if live == Live::Service && current.held.is_some() {
                    continue;
                } else {
                    enter(LoadedStep::AfterYield)?
                };
                continue;
            }
            (Live::Client, THREAD_EXIT_ID) if argument == 0 => return Ok(()),
            (Live::Client, THREAD_EXIT_ID) => return Err("reason=loaded_status"),
            // Only bytes cross the route.
            (_, CHANNEL_SEND_ID) if mask != 0 => (0, abi_err_bits(AbiErr::InvalidArgument)),
            (Live::Client, CHANNEL_SEND_ID) => {
                let sent = loaded_channel_send(
                    sched,
                    enter,
                    handles,
                    &mut ipc_box,
                    None::<&mut I>,
                    argument,
                    0,
                    args[0],
                    args[1],
                    0,
                    budget,
                )?;
                if sent.1 != 0 || to(sched, Rights::WRITE) != Some(CLIENT_EP) {
                    sent
                } else {
                    let ipc = ipc_box.first_mut().ok_or(PAIR)?;
                    let request = take(ipc, CLIENT_EP ^ 1, budget)?;
                    match route.submit(handles.child) {
                        Ok(_) => {
                            put(ipc, current.request ^ 1, &request, budget)?;
                            sent
                        }
                        Err(_) if put(ipc, CLIENT_EP ^ 1, NOT_READY, budget).is_ok() => sent,
                        // Its answers fill its endpoint: the request was not sent.
                        Err(_) => (0, abi_err_bits(AbiErr::RingFull)),
                    }
                }
            }
            (Live::Service, CHANNEL_SEND_ID) => {
                let at = to(sched, Rights::WRITE);
                if at == Some(current.console) {
                    // The route lets the run reach the console once, for the
                    // request it took, and never while it is suspended.
                    match current.taken.map(|id| route.dispatch(current.route, id)) {
                        Some(Err(RouteError::Paused)) => {
                            current.held = Some(Call::Admitted {
                                id,
                                argument,
                                mask,
                                args,
                            });
                            print_route(&mut route, route_sink)?;
                            if sched.block_current(0, false, budget, &NoopYield)
                                != Ok((thread, None))
                            {
                                return Err(SCHED);
                            }
                            let next = dispatch(sched, budget)?;
                            if !running(sched, client.thread, client.handles.child, &next)
                                || enter(LoadedStep::Swap { slot: SLOT })?
                                    != LoadedStop::MemoryOk(0)
                            {
                                return Err(SCHED);
                            }
                            live = Live::Client;
                            stop = enter(LoadedStep::AfterYield)?;
                            continue;
                        }
                        Some(Ok(())) => {
                            current.dispatched = true;
                            loaded_channel_send(
                                sched,
                                enter,
                                handles,
                                &mut ipc_box,
                                Some(&mut *services),
                                argument,
                                0,
                                args[0],
                                args[1],
                                0,
                                budget,
                            )?
                        }
                        _ => (0, abi_err_bits(AbiErr::AccessDenied)),
                    }
                } else {
                    let sent = loaded_channel_send(
                        sched,
                        enter,
                        handles,
                        &mut ipc_box,
                        None::<&mut I>,
                        argument,
                        0,
                        args[0],
                        args[1],
                        0,
                        budget,
                    )?;
                    if sent.1 != 0 || at != Some(current.request) {
                        sent
                    } else {
                        let ipc = ipc_box.first_mut().ok_or(PAIR)?;
                        let message = take(ipc, current.request ^ 1, budget)?;
                        if !current.ready {
                            if message != READY {
                                (0, abi_err_bits(AbiErr::BadState))
                            } else {
                                supervisor.yielded(sched, false, budget)?;
                                let slot = supervisor.init.service_slot(LOADED_SERVICE);
                                route.ready(&slot.ok_or(PAIR)?).map_err(|_| PAIR)?;
                                current.ready = true;
                                sent
                            }
                        } else if let Some(id) = current.taken.take() {
                            route.reply(current.route, id).map_err(|_| PAIR)?;
                            current.dispatched = false;
                            put(ipc, CLIENT_EP ^ 1, &message, budget)?;
                            sent
                        } else {
                            (0, abi_err_bits(AbiErr::BadState))
                        }
                    }
                }
            }
            (_, CHANNEL_RECEIVE_ID) => {
                let takes =
                    live == Live::Service && to(sched, Rights::READ) == Some(current.request);
                if takes && current.taken.is_some() {
                    // One request at a time.
                    (abi_err_bits(AbiErr::BadState), 0)
                } else {
                    let got = loaded_channel_receive(
                        sched,
                        enter,
                        handles,
                        &mut ipc_box,
                        argument,
                        mask,
                        args[0],
                        budget,
                    )?;
                    if takes && got.0 >> 32 == 0 {
                        let id = route.waiting().ok_or(PAIR)?;
                        route.receive(current.route, id).map_err(|_| PAIR)?;
                        current.taken = Some(id);
                    }
                    got
                }
            }
            _ => (0, abi_err_bits(AbiErr::NotImplemented)),
        };
        print_route(&mut route, route_sink)?;
        stop = enter(LoadedStep::AfterCall(answer.0, answer.1))?;
    })();
    // Unmap and scrub both before anything else, whatever they did.
    let started = run.as_ref().is_some_and(|run| run.started);
    retire_both(enter, live, started)?;
    outcome?;

    // The client exited, and the last run of the service never runs again.
    if sched.exit_current(0, budget, &NoopYield) != Ok(client.thread) {
        return Err(SCHED);
    }
    let last = run.take().ok_or(PAIR)?;
    end_run(
        &mut route,
        &mut ipc_box,
        &last,
        client.handles.child,
        budget,
    )?;
    let child = last.native.handles.child;
    let next = dispatch(sched, budget)?;
    if !running(sched, last.native.thread, child, &next)
        || sched.exit_current(0, budget, &NoopYield) != Ok(last.native.thread)
        || !matches!(
            dispatch(sched, budget)?,
            DispatchAction::Idle {
                next_deadline_ns: None,
                ..
            }
        )
    {
        return Err(SCHED);
    }
    ended[generation] = Some(close_native(sched, evidence, &last.native, false, budget)?);
    supervisor.closed(sched, child, budget)?;
    let slot = supervisor.init.service_slot(LOADED_SERVICE).ok_or(PAIR)?;
    route.closed(&slot).map_err(|_| PAIR)?;
    print_route(&mut route, route_sink)?;
    teardown_loaded_ipc(sched, &mut ipc_box, budget)?;
    let spent = close_native(sched, evidence, &client, false, budget)?;
    if route.open_requests() != 0 {
        return Err(PAIR);
    }
    Ok(PairRun {
        client: spent,
        runs: ended,
    })
}

/// Unmap and scrub the service's run, if it `started`, and then the client,
/// whichever of them has the window.
#[inline(never)]
fn retire_both(enter: &mut LoadedEntry<'_>, live: Live, started: bool) -> Result<(), &'static str> {
    let alone = match live {
        Live::Client => {
            !started || enter(LoadedStep::Discard { slot: SLOT })? == LoadedStop::MemoryOk(0)
        }
        Live::Service => {
            (!started || enter(LoadedStep::Reap)? == LoadedStop::Retired)
                && enter(LoadedStep::Swap { slot: SLOT })? == LoadedStop::MemoryOk(0)
        }
    };
    if !alone || enter(LoadedStep::Retire)? != LoadedStop::Retired {
        return Err("reason=loaded_retire");
    }
    Ok(())
}

/// `init` starts a run of the service: its region, its endpoints and its
/// thread. Its program starts the first time the client gives way.
fn start_run(
    sched: &mut Scheduler<'_>,
    supervisor: &mut LoadedSupervisor<'_>,
    route: &mut ServiceRoute,
    ipc_box: &mut [LoadedIpcState],
    generation: usize,
    idle: &mut dyn FnMut() -> Result<(), &'static str>,
    budget: &mut AllocBudget,
) -> Result<Run, &'static str> {
    let thread = *SERVICE_THREADS.get(generation).ok_or(PAIR)?;
    let rights = supervisor.start(sched, idle, budget)?;
    let (handles, held) = grant_loaded(sched, rights, PAIR_GRANT, budget)?;
    supervisor.bind(handles.child)?;
    let slot = supervisor.init.service_slot(LOADED_SERVICE).ok_or(PAIR)?;
    let route_run = route.start(&slot, handles.child).map_err(|_| PAIR)?;
    let ipc = ipc_box.first_mut().ok_or(PAIR)?;
    let tid = ipc
        .channels
        .spawn_thread(channel_thread(handles.child), budget)
        .map_err(|_| PAIR)?;
    let request = open_pair(ipc, tid, None, budget)?;
    let console = open_pair(ipc, tid, Some(ServiceKind::Console), budget)?;
    let request_object = endpoint_object(sched, handles, request, budget)?;
    let console_object = endpoint_object(sched, handles, console, budget)?;
    spawn_native(sched, thread, handles.child, budget)?;
    Ok(Run {
        native: Native {
            handles,
            held,
            thread,
            gateway: 0,
            space: None,
            dispatcher: GatewayDispatcher::new(),
            calls: 0,
            endpoints: [Some(request_object), Some(console_object)],
        },
        route: route_run,
        request,
        console,
        entry: (
            encode_handle(request_object).map_err(|_| PAIR)?,
            encode_handle(console_object).map_err(|_| PAIR)?,
        ),
        started: false,
        ready: false,
        taken: None,
        dispatched: false,
        held: None,
        waited: 0,
    })
}

/// A channel between a run's thread and the kernel's, at the first free
/// pair of endpoints after the client's. Returns the run's end.
fn open_pair(
    ipc: &mut LoadedIpcState,
    owner: ChanThreadId,
    kind: Option<ServiceKind>,
    budget: &mut AllocBudget,
) -> Result<usize, &'static str> {
    let idx = (1..MAX_LOADED_CHANNELS)
        .map(|pair| 2 * pair)
        .find(|&idx| ipc.endpoints[idx].is_none() && ipc.endpoints[idx + 1].is_none())
        .ok_or(PAIR)?;
    let (user, kernel) = ipc
        .channels
        .create_channel(owner, ipc.svc_tid, ROUTE_REQUESTS, MAX_LOADED_IO, 1, budget)
        .map_err(|_| PAIR)?;
    ipc.endpoints[idx] = Some(user);
    ipc.endpoints[idx + 1] = Some(kernel);
    ipc.closed[idx] = false;
    ipc.closed[idx + 1] = false;
    ipc.service_kinds[idx] = kind;
    Ok(idx)
}

/// The run can do nothing more. The route ends each request it had, and
/// the kernel tells the client how; the run's endpoints close, with
/// whatever waited in them.
fn end_run(
    route: &mut ServiceRoute,
    ipc_box: &mut [LoadedIpcState],
    run: &Run,
    client: RegionId,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let ends = route.stop(run.route).map_err(|_| PAIR)?;
    let ipc = ipc_box.first_mut().ok_or(PAIR)?;
    for ended in ends.into_iter().flatten() {
        let answer = match ended.end {
            RequestEnd::NotPerformed => NOT_PERFORMED,
            RequestEnd::Uncertain => UNCERTAIN,
            RequestEnd::Replied => return Err(PAIR),
        };
        if ended.client != client {
            return Err(PAIR);
        }
        put(ipc, CLIENT_EP ^ 1, answer, budget)?;
    }
    for idx in [run.request, run.request + 1, run.console, run.console + 1] {
        if let Some(ep) = ipc.endpoints[idx].take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "only an end that is not there cannot be closed"
            )]
            let _ = ipc.channels.close_endpoint(ep, false);
        }
        ipc.closed[idx] = true;
        ipc.service_kinds[idx] = None;
    }
    Ok(())
}

fn print_route(route: &mut ServiceRoute, sink: &mut RouteSink<'_>) -> Result<(), &'static str> {
    for event in route.events() {
        sink(event)?;
    }
    route.drain_events();
    (route.lost_events() == 0).then_some(()).ok_or(PAIR)
}

/// A channel thread of the run's region.
fn channel_thread(home_region: RegionId) -> ThreadConfig {
    ThreadConfig {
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
    }
}

/// An endpoint object for `idx` in a program's table: read and write,
/// nothing else.
fn endpoint_object(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    idx: usize,
    budget: &mut AllocBudget,
) -> Result<HandleValue, &'static str> {
    let mut opts = CreateOptions::value_cell(idx as u64);
    opts.kind = ObjectKind::ChannelEndpoint;
    opts.initial_rights = Rights::READ.union(Rights::WRITE);
    let mut access = sched.process_access().map_err(|_| PAIR)?;
    access
        .create_object(handles.table, handles.child, opts, None, budget)
        .map_err(|_| PAIR)
}

/// The endpoint that `bits` names in `table`, if it holds `rights`.
fn endpoint_index(
    sched: &Scheduler<'_>,
    table: TableId,
    bits: u64,
    rights: Rights,
) -> Option<usize> {
    let hv = decode_handle(bits).ok()?;
    let root = sched.regions().ok()?;
    let kind = Some(ObjectKind::ChannelEndpoint);
    let (_, object) = root
        .objects
        .authorize(&root.core, table, hv, kind, rights)
        .ok()?;
    usize::try_from(object.value).ok()
}

/// The message waiting at the kernel's end `idx`.
fn take(
    ipc: &mut LoadedIpcState,
    idx: usize,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, &'static str> {
    let ep = ipc.endpoints[idx].ok_or(PAIR)?;
    let message = ipc.channels.channel_receive(ep, budget).map_err(|_| PAIR)?;
    let message = message.ok_or(PAIR)?;
    let payload = message.payload.as_slice();
    let mut bytes = Vec::new();
    budget.charge().map_err(|_| PAIR)?;
    bytes.try_reserve_exact(payload.len()).map_err(|_| PAIR)?;
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

/// Send `bytes` from the kernel's end `idx`.
fn put(
    ipc: &mut LoadedIpcState,
    idx: usize,
    bytes: &[u8],
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let ep = ipc.endpoints[idx].ok_or(PAIR)?;
    ipc.channels
        .channel_send_one_way(None, ep, bytes, &[], budget)
        .map(|_| ())
        .map_err(|_| PAIR)
}

fn spawn_native(
    sched: &mut Scheduler<'_>,
    id: u64,
    home_region: RegionId,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let spec = ThreadSpec {
        id,
        home_region,
        group: 1,
        base_priority: 4,
        budget_ceiling: PAIR_GRANT.priority_ceiling,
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
    };
    sched
        .spawn_thread(spec, budget, &NoopYield)
        .map_err(|_| SCHED)
}

fn dispatch(
    sched: &mut Scheduler<'_>,
    budget: &mut AllocBudget,
) -> Result<DispatchAction, &'static str> {
    sched.dispatch_cpu(0, budget, &NoopYield).map_err(|_| SCHED)
}

/// `thread`, of `home`, runs now.
fn running(sched: &Scheduler<'_>, thread: u64, home: RegionId, action: &DispatchAction) -> bool {
    matches!(
        action,
        DispatchAction::Switch {
            to,
            lane: LaneKind::Ready,
            ..
        } if *to == thread
    ) && sched.thread(thread).is_ok_and(|t| {
        t.home_region == home && matches!(t.state, ThreadState::Running { cpu: 0, .. })
    })
}

/// Admit one gateway call of `program` as for a single loaded program, and
/// charge it to its region.
fn admit(
    sched: &mut Scheduler<'_>,
    evidence: &EvidenceRuntime,
    program: &mut Native,
    stop: LoadedStop,
    budget: &mut AllocBudget,
) -> Result<Call, &'static str> {
    let LoadedStop::Call {
        root,
        id,
        instruction,
        argument,
        mask,
        args,
    } = stop
    else {
        return Err("reason=loaded_refused");
    };
    let gateway = program.gateway;
    if instruction != gateway + 16 * u64::from(id) {
        return Err("reason=loaded_gateway");
    }
    let space = bind_space(&mut program.space, root, gateway).ok_or("reason=loaded_gateway")?;
    let expected = native_call_name(id).ok_or("reason=loaded_call")?;
    let child = program.handles.child;
    if program.calls >= LOADED_CALL_COUNT
        || sched
            .region_step(RegionOp::SpendCpu(child, 1), budget)
            .is_err()
    {
        return Err("reason=loaded_accounting");
    }
    program.calls += 1;
    let request = native_request(
        id,
        argument,
        instruction,
        gateway,
        evidence.audit_degraded(),
    );
    let mut admitted = false;
    let dispatched = program
        .dispatcher
        .dispatch_with(space, &request, |_, desc| {
            if desc.name != expected || desc.number != request.call_number {
                return AbiOutcome::Err(AbiErr::AbiMismatch);
            }
            admitted = true;
            AbiOutcome::Ok(0)
        });
    let TrapDisposition::NativeDispatched { outcome, .. } = dispatched else {
        return Err("reason=loaded_gateway");
    };
    if !admitted {
        if outcome == AbiOutcome::Err(AbiErr::AuditDegraded) {
            return Ok(Call::Answered(0, abi_err_bits(AbiErr::AuditDegraded)));
        }
        return Err("reason=loaded_gateway");
    }
    if id == ABI_QUERY_ID {
        return Ok(if argument == 0 {
            Call::Answered(u64::from(NATIVE_ABI_VERSION), LOADED_ABI_CAPS)
        } else {
            Call::Answered(0, abi_err_bits(AbiErr::InvalidArgument))
        });
    }
    Ok(Call::Admitted {
        id,
        argument,
        mask,
        args,
    })
}

/// Close a program's region, as for a single loaded program, and check what
/// it spent and that nothing it held still works. A stopped run's region
/// is cancelled already.
fn close_native(
    sched: &mut Scheduler<'_>,
    evidence: &mut EvidenceRuntime,
    program: &Native,
    stopped: bool,
    budget: &mut AllocBudget,
) -> Result<(u64, u64), &'static str> {
    let child = program.handles.child;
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
        || before_spent < program.calls
        || before_spent
            .checked_add(before_prot)
            .and_then(|v| v.checked_add(before_free))
            != Some(PAIR_GRANT.cpu)
    {
        return Err(REGION);
    }
    let ops = [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ];
    for op in &ops[usize::from(stopped)..] {
        if sched.region_step(*op, budget) != Ok(RegionReply::Done) {
            return Err(REGION);
        }
    }
    if stopped {
        evidence
            .emit_supervision_restart(ROOT_REGION, EVIDENCE_SVC_WITNESSD, budget)
            .map_err(|_| "reason=nucleus_evidence")?;
    }
    evidence
        .emit_teardown_audit(
            1,
            child,
            AuditKind::ForcedFinalization,
            program.thread,
            budget,
        )
        .map_err(|_| "reason=nucleus_evidence")?;
    let root = sched.regions().map_err(|_| REGION)?;
    let closed = root.core.account(child).map_err(|_| REGION)?;
    let tombstone = closed.tombstone.ok_or(REGION)?;
    let spent = tombstone.final_cpu_spent;
    let refund = PAIR_GRANT.cpu.checked_sub(spent).ok_or(REGION)?;
    let UserHandles { table, issued, .. } = program.handles;
    let alive = |hv: HandleValue| {
        root.objects
            .authorize(&root.core, table, hv, None, Rights::NONE)
            .is_ok()
    };
    if closed.phase != RegionPhase::Closed
        || tombstone.parent != Some(ROOT_REGION)
        || tombstone.outcome != RegionOutcome::Cancelled(CancelKind::User)
        || tombstone.historical_grant != PAIR_GRANT
        || spent != before_spent + before_prot
        || refund != before_free
        || tombstone.leaked_obligations != 0
        || root.objects.owned_entry_count(child) != 0
        || root.objects.read_value(&root.core, table, issued).is_ok()
        || alive(issued)
        || program.endpoints.into_iter().flatten().any(alive)
    {
        return Err(REGION);
    }
    // The root's own handle to the same object outlived the region. The
    // root then releases it.
    let own = root.table_id;
    if root.objects.read_value(&root.core, own, program.held) != Ok(LOADED_VALUE)
        || sched.region_step(RegionOp::Release(program.held), budget) != Ok(RegionReply::Done)
    {
        return Err(REGION);
    }
    let root = sched.regions().map_err(|_| REGION)?;
    if root.objects.read_value(&root.core, own, program.held) != Err(ObjectError::StaleHandle) {
        return Err(REGION);
    }
    Ok((spent, refund))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{SimLoadedIo, WINDOW, fixed_stop, three_segment_elf};
    use super::*;
    use core::cell::RefCell;
    use fos_frame_api::trap::LOADED_BLOCKS;
    use std::string::String;

    const ROOT: u64 = 0x4300_0000;
    /// The data page of [`three_segment_elf`], where each program keeps its
    /// buffers.
    const DATA: u64 = WINDOW.base + 2 * PAGE as u64;
    const ANSWER: u64 = DATA + 256;
    const HEARD: u64 = DATA + 512;
    const WRITE: &[u8] = b"CON:WRITE:";
    const ROUNDS: usize = 3;
    const WOULD_BLOCK: u64 = abi_err_bits(AbiErr::WouldBlock);

    fn call(id: u16, argument: u64, mask: u64, args: [u64; 4]) -> LoadedStop {
        let instruction = WINDOW.gateway + 16 * u64::from(id);
        LoadedStop::Call {
            root: ROOT,
            id,
            instruction,
            argument,
            mask,
            args,
        }
    }

    fn send(ep: u64, va: u64, len: usize) -> LoadedStop {
        call(CHANNEL_SEND_ID, ep, 0, [va, len as u64, 0, 0])
    }

    fn receive(ep: u64, va: u64) -> LoadedStop {
        call(CHANNEL_RECEIVE_ID, ep, va, [200, 0, 0, 0])
    }

    fn give_way() -> LoadedStop {
        call(THREAD_YIELD_ID, 0, 0, [0; 4])
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Begin,
        /// Send the round's request (client), or take one (service).
        Ask,
        /// The send was answered.
        Sent,
        Receiving,
        /// The client gave way while its answer was not there yet.
        Waiting,
        /// The service's request is at the console.
        Written,
        /// It heard the console's answer, and passes it on.
        Heard,
    }

    /// What goes wrong in a boot that is to fail.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Defect {
        #[default]
        None,
        /// The service garbles its command to the console, which refuses it,
        /// and the client exits with a status.
        Command,
        /// The client faults once the service has started.
        Client,
        /// The service faults with a request in hand.
        Service,
        /// The service is no program at all.
        Image,
    }

    /// The protocol of the assembled client and service in `main.rs`, one
    /// call at a time.
    struct Program {
        defect: Defect,
        service: bool,
        image: LoadedImage,
        ram: Vec<u8>,
        step: Step,
        round: usize,
        heard: Vec<Vec<u8>>,
        /// How often it asked for an answer that was not there.
        unanswered: usize,
    }

    impl Program {
        fn mem(&mut self, va: u64, len: usize) -> &mut [u8] {
            let at = self.image.user_slice_offset(WINDOW, va, len, true).unwrap();
            &mut self.ram[at..at + len]
        }

        fn next(&mut self, result: Option<(u64, u64)>) -> LoadedStop {
            let faults = match self.defect {
                Defect::Client => !self.service && self.step == Step::Ask,
                Defect::Service => {
                    self.service
                        && self.step == Step::Receiving
                        && result.is_some_and(|(value, _)| value != WOULD_BLOCK)
                }
                _ => false,
            };
            if faults {
                LoadedStop::Refused {
                    pc: WINDOW.base + 0x1010,
                    syndrome: 6 << 32,
                }
            } else if self.service {
                self.serve(result)
            } else {
                self.ask(result)
            }
        }

        fn ask(&mut self, result: Option<(u64, u64)>) -> LoadedStop {
            let ep = self.image.initial_handle;
            match self.step {
                Step::Begin => {
                    self.step = Step::Ask;
                    give_way()
                }
                Step::Ask => {
                    let text = std::format!("pair {}\n", self.round + 1);
                    self.mem(DATA, text.len()).copy_from_slice(text.as_bytes());
                    self.step = Step::Sent;
                    send(ep, DATA, text.len())
                }
                Step::Sent => {
                    assert_eq!(result.map(|r| r.1), Some(0), "the send failed");
                    self.step = Step::Receiving;
                    receive(ep, ANSWER)
                }
                Step::Waiting => {
                    self.step = Step::Receiving;
                    receive(ep, ANSWER)
                }
                Step::Receiving => {
                    let (value, _) = result.unwrap();
                    if value == WOULD_BLOCK {
                        self.unanswered += 1;
                        self.step = Step::Waiting;
                        return give_way();
                    }
                    let answer = self.mem(ANSWER, value as usize).to_vec();
                    self.heard.push(answer.clone());
                    if answer.starts_with(b"OK:") || answer == UNCERTAIN {
                        self.round += 1;
                        if self.round == ROUNDS {
                            return call(THREAD_EXIT_ID, 0, 0, [0; 4]);
                        }
                        self.step = Step::Ask;
                        self.ask(None)
                    } else if answer == NOT_READY || answer == NOT_PERFORMED {
                        self.step = Step::Ask;
                        give_way()
                    } else {
                        call(THREAD_EXIT_ID, 3, 0, [0; 4])
                    }
                }
                Step::Written | Step::Heard => unreachable!(),
            }
        }

        fn serve(&mut self, result: Option<(u64, u64)>) -> LoadedStop {
            let (request, console) = (self.image.initial_handle, self.image.service_handle);
            match self.step {
                Step::Begin => {
                    self.mem(DATA, READY.len()).copy_from_slice(READY);
                    self.step = Step::Ask;
                    send(request, DATA, READY.len())
                }
                Step::Ask => {
                    self.step = Step::Receiving;
                    receive(request, DATA + WRITE.len() as u64)
                }
                Step::Receiving => {
                    let (value, _) = result.unwrap();
                    if value == WOULD_BLOCK {
                        self.step = Step::Ask;
                        return give_way();
                    }
                    self.mem(DATA, WRITE.len()).copy_from_slice(WRITE);
                    if self.defect == Defect::Command {
                        self.mem(DATA, 1)[0] ^= 0xff;
                    }
                    self.step = Step::Written;
                    send(console, DATA, WRITE.len() + value as usize)
                }
                Step::Written => {
                    assert_eq!(result.map(|r| r.1), Some(0), "the console refused");
                    self.step = Step::Heard;
                    receive(console, HEARD)
                }
                Step::Heard => {
                    let (len, _) = result.unwrap();
                    self.step = Step::Ask;
                    send(request, HEARD, len as usize)
                }
                Step::Sent | Step::Waiting => unreachable!(),
            }
        }
    }

    /// Frame's side: one program in the window and one in its spare place.
    #[derive(Default)]
    struct Window {
        defect: Defect,
        live: Option<Program>,
        parked: Option<Program>,
        staged: Option<Vec<u8>>,
        steps: Vec<&'static str>,
        heard: Vec<Vec<u8>>,
        unanswered: usize,
    }

    const ORDER: &str = "reason=loaded_order";

    impl Window {
        fn live(&mut self) -> Result<&mut Program, &'static str> {
            self.live.as_mut().ok_or(ORDER)
        }

        fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
            Ok(match step {
                LoadedStep::Stage { va, src } => {
                    let size = LOADED_BLOCKS * LoadedWindow::BLOCK_BYTES;
                    let ram = self.staged.get_or_insert_with(|| std::vec![0; size]);
                    let at = WINDOW.at(va).offset(va, src.len()).ok_or(ORDER)?;
                    ram[at..at + src.len()].copy_from_slice(src);
                    LoadedStop::MemoryOk(src.len())
                }
                LoadedStep::Start(image) => {
                    let ram = self.staged.take().ok_or(ORDER)?;
                    if self.live.is_some() {
                        return Err(ORDER);
                    }
                    self.steps.push("start");
                    let service = self.parked.is_some();
                    let program = self.live.insert(Program {
                        defect: self.defect,
                        service,
                        image: *image,
                        ram,
                        step: Step::Begin,
                        round: 0,
                        heard: Vec::new(),
                        unanswered: 0,
                    });
                    program.next(None)
                }
                LoadedStep::AfterCall(value, status) => self.live()?.next(Some((value, status))),
                LoadedStep::AfterYield => self.live()?.next(None),
                LoadedStep::ReadUser { va, dst } => {
                    let program = self.live()?;
                    let at = program
                        .image
                        .user_slice_offset(WINDOW, va, dst.len(), false);
                    let Some(at) = at else {
                        return Ok(LoadedStop::MemoryDenied);
                    };
                    dst.copy_from_slice(&program.ram[at..at + dst.len()]);
                    LoadedStop::MemoryOk(dst.len())
                }
                LoadedStep::WriteUser { va, src } => {
                    let program = self.live()?;
                    let at = program.image.user_slice_offset(WINDOW, va, src.len(), true);
                    let Some(at) = at else {
                        return Ok(LoadedStop::MemoryDenied);
                    };
                    program.ram[at..at + src.len()].copy_from_slice(src);
                    LoadedStop::MemoryOk(src.len())
                }
                LoadedStep::Swap { slot: 0 } => {
                    if self.live.is_none() && self.parked.is_none() {
                        return Err(ORDER);
                    }
                    core::mem::swap(&mut self.live, &mut self.parked);
                    self.steps.push("swap");
                    LoadedStop::MemoryOk(0)
                }
                LoadedStep::Reap => {
                    self.live.take().filter(|p| p.service).ok_or(ORDER)?;
                    self.steps.push("reap");
                    LoadedStop::Retired
                }
                LoadedStep::Discard { slot: 0 } => {
                    self.parked.take().filter(|p| p.service).ok_or(ORDER)?;
                    self.steps.push("discard");
                    LoadedStop::MemoryOk(0)
                }
                LoadedStep::Retire if self.parked.is_none() => {
                    let client = self.live.take().filter(|p| !p.service).ok_or(ORDER)?;
                    self.heard = client.heard;
                    self.unanswered = client.unanswered;
                    self.steps.push("retire");
                    LoadedStop::Retired
                }
                _ => return Err(ORDER),
            })
        }
    }

    struct Seen {
        result: Result<(), &'static str>,
        marker: String,
        window: Window,
        console: Vec<Vec<u8>>,
        /// Each route event: name, generation and request.
        route: Vec<(String, u32, String)>,
        supervision: Vec<String>,
    }

    fn boot(fault: PairFault) -> Seen {
        boot_with(fault, Defect::None)
    }

    fn boot_with(fault: PairFault, defect: Defect) -> Seen {
        let elf = three_segment_elf(62, 6);
        let service = if defect == Defect::Image {
            &elf[1..]
        } else {
            &elf[..]
        };
        let mut io = SimLoadedIo::new(b"ID=frankenos\n");
        let route = RefCell::new(Vec::new());
        let supervision = RefCell::new(Vec::new());
        let mut route_sink = |event: &RouteEvent| {
            let mut line = String::new();
            write_route_line(&mut line, "x86_64", "a-1", event)?;
            let fields: Vec<&str> = line.split_whitespace().collect();
            let name = fields[0].strip_prefix("FOS_ROUTE:").unwrap().into();
            let generation = fields[4]
                .strip_prefix("generation=")
                .unwrap()
                .parse()
                .unwrap();
            let request = fields[6].strip_prefix("request=").unwrap().into();
            assert_eq!(event.generation, generation);
            route.borrow_mut().push((name, generation, request));
            Ok(())
        };
        let mut supervision_sink = |line: &SerialAuditLine, region: Option<RegionId>| {
            let mut text = String::new();
            write_supervision_line(&mut text, "x86_64", "a-1", line, region)?;
            let event = text.split_whitespace().next().unwrap();
            supervision
                .borrow_mut()
                .push(event.strip_prefix("FOS_SVC:").unwrap().into());
            assert!(region.is_some(), "{text}");
            Ok(())
        };
        let window = RefCell::new(Window {
            defect,
            ..Window::default()
        });
        let mut frame = |step: LoadedStep<'_>| window.borrow_mut().step(step);
        let mut visits = [0; 2];
        let mut marker = String::new();
        let mut fixed = fixed_stop;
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
                enter: &mut frame,
                window: WINDOW,
                source: ProgramSource::Memory(&elf),
                isa: TargetIsa::X86_64,
                restart: None,
                refused: None,
                linux_personality: false,
                services: Some(&mut io),
                boot_entropy: None,
                pair: Some(PairService {
                    elf: service,
                    fault,
                    supervision: &mut supervision_sink,
                    route: &mut route_sink,
                }),
            }),
        );
        Seen {
            result,
            marker,
            window: window.into_inner(),
            console: io.console_writes,
            route: route.into_inner(),
            supervision: supervision.into_inner(),
        }
    }

    /// The route's events, `(name, generation, request)`.
    fn events(expected: &[(&str, u32, &str)]) -> Vec<(String, u32, String)> {
        expected
            .iter()
            .map(|&(name, generation, request)| (name.into(), generation, request.into()))
            .collect()
    }

    fn served(generation: u32, request: &str) -> [(&str, u32, &str); 4] {
        [
            ("submit", generation, request),
            ("receive", generation, request),
            ("dispatch", generation, request),
            ("replied", generation, request),
        ]
    }

    fn rounds() -> Vec<Vec<u8>> {
        (1..=ROUNDS)
            .map(|n| std::format!("pair {n}\n").into_bytes())
            .collect()
    }

    #[test]
    fn a_client_is_served_through_the_route_by_the_ready_run() {
        let seen = boot(PairFault::None);
        assert_eq!(
            seen.result,
            Ok(()),
            "{:?}",
            (&seen.route, &seen.supervision, &seen.window.steps)
        );
        assert!(
            seen.marker.ends_with(" exited=1 retired=1"),
            "{}",
            seen.marker
        );
        assert_eq!(seen.console, rounds());
        assert_eq!(seen.window.heard, std::vec![b"OK:7".to_vec(); ROUNDS]);
        assert_eq!(seen.window.unanswered, ROUNDS);
        let mut expected = std::vec![("start", 1, "none"), ("ready", 1, "none")];
        expected.extend(served(1, "1"));
        expected.extend(served(1, "2"));
        expected.extend(served(1, "3"));
        expected.extend([("stop", 1, "none"), ("closed", 1, "none")]);
        assert_eq!(seen.route, events(&expected));
        assert_eq!(seen.supervision, ["start", "ready", "stop"]);
        let steps = &seen.window.steps;
        assert_eq!(steps[..3], ["start", "swap", "start"]);
        assert_eq!(steps[steps.len() - 2..], ["discard", "retire"]);
    }

    #[test]
    fn a_run_stopped_before_the_console_is_told_as_not_performed_and_the_next_serves() {
        let seen = boot(PairFault::Received);
        assert_eq!(
            seen.result,
            Ok(()),
            "{:?}",
            (&seen.route, &seen.supervision, &seen.window.steps)
        );
        // The first request reached the console once, from the second run.
        assert_eq!(seen.console, rounds());
        let mut heard = std::vec![NOT_PERFORMED.to_vec()];
        heard.extend(std::vec![b"OK:7".to_vec(); ROUNDS]);
        assert_eq!(seen.window.heard, heard);
        let mut expected = std::vec![
            ("start", 1, "none"),
            ("ready", 1, "none"),
            ("submit", 1, "1"),
            ("receive", 1, "1"),
            ("stop", 1, "none"),
            ("not_performed", 1, "1"),
            ("closed", 1, "none"),
            ("start", 2, "none"),
            ("ready", 2, "none"),
        ];
        expected.extend(served(2, "2"));
        expected.extend(served(2, "3"));
        expected.extend(served(2, "4"));
        expected.extend([("stop", 2, "none"), ("closed", 2, "none")]);
        assert_eq!(seen.route, events(&expected));
        assert_eq!(
            seen.supervision,
            [
                "start", "ready", "fault", "closed", "grant", "restart", "ready", "stop"
            ]
        );
        assert!(seen.window.steps.contains(&"reap"));
    }

    #[test]
    fn a_run_stopped_after_the_console_is_told_as_uncertain_and_never_repeated() {
        let seen = boot(PairFault::Dispatched);
        assert_eq!(
            seen.result,
            Ok(()),
            "{:?}",
            (&seen.route, &seen.supervision, &seen.window.steps)
        );
        // The first run wrote the first request; the client did not ask again.
        assert_eq!(seen.console, rounds());
        let mut heard = std::vec![UNCERTAIN.to_vec(), NOT_READY.to_vec()];
        heard.extend(std::vec![b"OK:7".to_vec(); ROUNDS - 1]);
        assert_eq!(seen.window.heard, heard);
        let mut expected = std::vec![
            ("start", 1, "none"),
            ("ready", 1, "none"),
            ("submit", 1, "1"),
            ("receive", 1, "1"),
            ("dispatch", 1, "1"),
            ("stop", 1, "none"),
            ("uncertain", 1, "1"),
            ("closed", 1, "none"),
            ("start", 2, "none"),
            ("ready", 2, "none"),
        ];
        expected.extend(served(2, "2"));
        expected.extend(served(2, "3"));
        expected.extend([("stop", 2, "none"), ("closed", 2, "none")]);
        assert_eq!(seen.route, events(&expected));
    }

    #[test]
    fn a_suspended_run_reaches_the_console_only_once_it_is_resumed() {
        let seen = boot(PairFault::Suspended);
        assert_eq!(
            seen.result,
            Ok(()),
            "{:?}",
            (&seen.route, &seen.supervision, &seen.window.steps)
        );
        assert_eq!(seen.console, rounds());
        // The client heard nothing until the run was resumed, and then the
        // answer to the request it had made once.
        assert_eq!(seen.window.heard, std::vec![b"OK:7".to_vec(); ROUNDS]);
        assert_eq!(seen.window.unanswered, ROUNDS + SUSPENDED_YIELDS as usize);
        let mut expected = std::vec![
            ("start", 1, "none"),
            ("ready", 1, "none"),
            ("submit", 1, "1"),
            ("receive", 1, "1"),
            ("pause", 1, "none"),
            ("resume", 1, "none"),
            ("dispatch", 1, "1"),
            ("replied", 1, "1"),
        ];
        expected.extend(served(1, "2"));
        expected.extend(served(1, "3"));
        expected.extend([("stop", 1, "none"), ("closed", 1, "none")]);
        assert_eq!(seen.route, events(&expected));
        assert_eq!(seen.supervision, ["start", "ready", "stop"]);
    }

    #[test]
    fn both_programs_are_scrubbed_whatever_ends_the_pair() {
        for (defect, reason, last) in [
            (
                Defect::Command,
                "reason=loaded_status",
                &["swap", "discard", "retire"][..],
            ),
            (
                Defect::Client,
                "reason=loaded_refused",
                &["swap", "discard", "retire"][..],
            ),
            (
                Defect::Service,
                "reason=loaded_refused",
                &["reap", "swap", "retire"][..],
            ),
            (
                Defect::Image,
                "reason=loaded_elf",
                &["start", "swap", "swap", "retire"][..],
            ),
        ] {
            let seen = boot_with(PairFault::None, defect);
            let steps = &seen.window.steps;
            assert_eq!(seen.result, Err(reason), "{defect:?} {steps:?}");
            assert!(steps.ends_with(last), "{defect:?} {steps:?}");
            assert!(seen.window.live.is_none() && seen.window.parked.is_none());
            assert_eq!(seen.console, Vec::<Vec<u8>>::new(), "{defect:?}");
        }
    }
}
