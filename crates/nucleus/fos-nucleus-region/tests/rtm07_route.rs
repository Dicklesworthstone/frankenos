//! `RTM.07` / `RTM.01` (`fos-nfxov`): the way from a client to the one
//! instance of a service that is ready, over the real `InitSupervisor` and
//! `RegionRuntime`. Simulated: two principals and a disk that only this file
//! writes, so what the client is told can be held against what was done.
use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{HandleValue, RegionId};
use fos_nucleus_region::init_supervisor::{
    InitSupervisor, RestartPolicy, ServiceManifest, ServiceSlot,
};
use fos_nucleus_region::service_route::{
    Ended, Instance, ROUTE_EVENTS, ROUTE_REQUESTS, RequestEnd, RequestId, RouteError,
    RouteEventKind, ServiceRoute,
};
use fos_nucleus_region::{ROOT_REGION, RegionOp, RegionReply, RegionRuntime};
use std::collections::BTreeMap;

const SERVICE: u64 = 7;
const OTHER: u64 = 8;

/// `init` with the service and another, and the real regions below it.
struct Boot {
    init: InitSupervisor,
    regions: RegionRuntime,
    now: u64,
}

impl Boot {
    fn new(seed: u64) -> Self {
        let alloc = &mut AllocBudget::unlimited();
        let mut init = InitSupervisor::new(0x3, seed, None, 32, 16);
        for (id, tag) in [(SERVICE, &b"blockd"[..]), (OTHER, b"netd")] {
            let manifest = ServiceManifest::new(
                id,
                tag,
                0x1,
                &[],
                &[],
                RestartPolicy::Permanent,
                u32::MAX,
                u64::MAX,
                2,
                8,
                false,
                true,
            )
            .unwrap();
            init.register_manifest(manifest, alloc).unwrap();
        }
        init.validate_and_plan_boot_order(alloc).unwrap();
        Self {
            init,
            regions: RegionRuntime::new_cost(1 << 20, 4096, alloc).unwrap(),
            now: 1,
        }
    }

    fn slot(&self, service: u64) -> ServiceSlot {
        self.init.service_slot(service).unwrap()
    }

    fn carve(&mut self) -> RegionId {
        let step = RegionOp::Carve(ROOT_REGION, 16);
        match self.regions.step(step, &mut AllocBudget::unlimited()) {
            Ok(RegionReply::Child(region)) => region,
            other => panic!("{other:?}"),
        }
    }

    fn close(&mut self, region: RegionId) {
        for op in [
            RegionOp::Cancel(region),
            RegionOp::Drain(region),
            RegionOp::Finalize(region),
            RegionOp::Close(region),
        ] {
            let done = self.regions.step(op, &mut AllocBudget::unlimited());
            assert_eq!(done, Ok(RegionReply::Done), "{op:?}");
        }
    }

    /// Start `service`, for the first time or after its last run closed.
    fn start(&mut self, service: u64) -> ServiceSlot {
        let alloc = &mut AllocBudget::unlimited();
        if self.slot(service).start_count == 0 {
            self.init.start_service(service, self.now, alloc).unwrap();
        } else {
            self.now = self.now.max(self.slot(service).next_restart_earliest_tick);
            self.init
                .spawn_replacement(service, self.now, alloc)
                .unwrap();
        }
        self.init.drain_to_serial_sink();
        self.slot(service)
    }

    fn ready(&mut self, service: u64) -> ServiceSlot {
        let alloc = &mut AllocBudget::unlimited();
        self.init.signal_ready(service, self.now, alloc).unwrap();
        self.init.drain_to_serial_sink();
        self.slot(service)
    }

    fn fault(&mut self, service: u64) {
        let alloc = &mut AllocBudget::unlimited();
        self.init.fault_service(service, self.now, alloc).unwrap();
        self.init.drain_to_serial_sink();
    }

    fn closed(&mut self, service: u64, region: RegionId) -> ServiceSlot {
        self.close(region);
        let token = self.slot(service).active_region_id;
        self.init
            .complete_region_closure(service, token, self.now, &mut AllocBudget::unlimited())
            .unwrap();
        self.init.drain_to_serial_sink();
        self.slot(service)
    }
}

fn kinds(route: &ServiceRoute) -> Vec<RouteEventKind> {
    route.events().iter().map(|event| event.kind).collect()
}

#[test]
fn a_request_reaches_only_the_instance_that_is_ready() {
    let alloc = &mut AllocBudget::unlimited();
    let mut boot = Boot::new(1);
    let mut route = ServiceRoute::new(SERVICE, alloc).unwrap();
    let client = boot.carve();
    let region = boot.carve();

    // Nothing is ready: refused, and nothing is kept for later.
    assert_eq!(route.submit(client), Err(RouteError::NotReady));
    assert_eq!(
        route.start(&boot.slot(SERVICE), region),
        Err(RouteError::Supervisor),
        "init has not started it"
    );
    let other = boot.start(OTHER);
    assert_eq!(route.start(&other, region), Err(RouteError::Supervisor));
    let started = boot.start(SERVICE);
    assert_eq!(route.ready(&started), Err(RouteError::Supervisor));
    assert_eq!(
        route.start(&started, ROOT_REGION),
        Err(RouteError::Overlap),
        "never in the kernel's own region"
    );
    let first = route.start(&started, region).unwrap();
    assert_eq!((first.generation, first.region), (1, region));
    assert_eq!(route.start(&started, client), Err(RouteError::Overlap));

    // Started is not ready, and another service's readiness is not this one's.
    assert_eq!(route.submit(client), Err(RouteError::NotReady));
    assert_eq!(route.ready(&started), Err(RouteError::Supervisor));
    let other = boot.ready(OTHER);
    assert_eq!(route.ready(&other), Err(RouteError::Supervisor));
    assert_eq!((route.serving(), route.open_requests()), (None, 0));
    let ready = boot.ready(SERVICE);
    route.ready(&ready).unwrap();
    assert_eq!(route.ready(&ready), Err(RouteError::Supervisor), "once");
    assert_eq!(route.serving(), Some(first));
    assert_eq!(
        route.submit(region),
        Err(RouteError::Overlap),
        "its own client"
    );

    // Each step once, in order, and only by the instance that is ready.
    let id = route.submit(client).unwrap();
    assert_eq!(route.waiting(), Some(id));
    let stranger = Instance {
        generation: 2,
        ..first
    };
    for by in [stranger, Instance { token: 99, ..first }] {
        assert_eq!(route.receive(by, id), Err(RouteError::StaleInstance));
    }
    assert_eq!(route.dispatch(first, id), Err(RouteError::WrongOrder));
    assert_eq!(route.reply(first, id), Err(RouteError::WrongOrder));
    route.receive(first, id).unwrap();
    assert_eq!(route.receive(first, id), Err(RouteError::WrongOrder));
    assert_eq!(route.waiting(), None);
    route.pause(first, true).unwrap();
    assert_eq!(route.dispatch(first, id), Err(RouteError::Paused));
    assert_eq!(route.reply(first, id), Err(RouteError::Paused));
    route.pause(first, false).unwrap();
    route.dispatch(first, id).unwrap();
    assert_eq!(
        route.dispatch(first, id),
        Err(RouteError::WrongOrder),
        "one device request for one client request"
    );
    assert_eq!(route.reply(first, id), Ok(client));
    assert_eq!(route.reply(first, id), Err(RouteError::WrongOrder));
    use RouteEventKind::{Dispatch, End, Pause, Ready, Receive, Resume, Start, Submit};
    assert_eq!(
        kinds(&route),
        [
            Start,
            Ready,
            Submit,
            Receive,
            Pause,
            Resume,
            Dispatch,
            End(RequestEnd::Replied)
        ]
    );
    assert!(
        route
            .events()
            .iter()
            .all(|e| (e.generation, e.region) == (1, region))
    );

    // A bounded number at once.
    for _ in 0..ROUTE_REQUESTS {
        route.submit(client).unwrap();
    }
    assert_eq!(route.submit(client), Err(RouteError::Full));

    // Without memory there is no route.
    let none = ServiceRoute::new(SERVICE, &mut AllocBudget::fail_on(1));
    assert_eq!(none.err(), Some(RouteError::OutOfMemory));
}

#[test]
fn a_stop_tells_each_client_what_was_done_and_the_next_run_starts_clean() {
    let alloc = &mut AllocBudget::unlimited();
    let mut boot = Boot::new(2);
    let mut route = ServiceRoute::new(SERVICE, alloc).unwrap();
    let (client, region) = (boot.carve(), boot.carve());
    let slot = boot.start(SERVICE);
    let first = route.start(&slot, region).unwrap();
    let slot = boot.ready(SERVICE);
    route.ready(&slot).unwrap();
    let answered = route.submit(client).unwrap();
    route.receive(first, answered).unwrap();
    route.reply(first, answered).unwrap();
    let sent = route.submit(client).unwrap();
    let taken = route.submit(client).unwrap();
    // Reuses the place of the answered one, so places are not in order.
    let queued = route.submit(client).unwrap();
    route.receive(first, sent).unwrap();
    route.receive(first, taken).unwrap();
    route.dispatch(first, sent).unwrap();

    boot.fault(SERVICE);
    let ends = route.stop(first).unwrap();
    assert_eq!(
        ends.iter().flatten().copied().collect::<Vec<_>>(),
        [
            (sent, RequestEnd::Uncertain),
            (taken, RequestEnd::NotPerformed),
            (queued, RequestEnd::NotPerformed),
        ]
        .map(|(id, end)| Ended { id, client, end })
    );
    // The events say that this run stopped, then how each request ended.
    let told = &route.events()[route.events().len() - 4..];
    assert_eq!(
        told.iter()
            .map(|event| (event.kind, event.request))
            .collect::<Vec<_>>(),
        [
            (RouteEventKind::Stop, None),
            (RouteEventKind::End(RequestEnd::Uncertain), Some(sent)),
            (RouteEventKind::End(RequestEnd::NotPerformed), Some(taken)),
            (RouteEventKind::End(RequestEnd::NotPerformed), Some(queued)),
        ]
    );
    assert_eq!(
        (told[0].generation, told[0].region),
        (first.generation, first.region)
    );
    assert_eq!((route.open_requests(), route.serving()), (0, None));
    assert_eq!(route.stop(first), Err(RouteError::NotReady), "once");
    // It can finish nothing, and nobody can ask yet.
    for step in [ServiceRoute::receive, ServiceRoute::dispatch] {
        assert_eq!(step(&mut route, first, sent), Err(RouteError::NotReady));
    }
    assert_eq!(route.reply(first, sent), Err(RouteError::NotReady));
    assert_eq!(route.submit(client), Err(RouteError::NotReady));

    // No other run before `init` saw this one's region close.
    let draining = boot.slot(SERVICE);
    assert_eq!(route.closed(&draining), Err(RouteError::Supervisor));
    assert_eq!(route.start(&draining, client), Err(RouteError::Supervisor));
    let slot = boot.closed(SERVICE, region);
    route.closed(&slot).unwrap();
    assert_eq!(route.closed(&slot), Err(RouteError::Supervisor), "once");

    let slot = boot.start(SERVICE);
    assert_eq!(
        route.start(&slot, region),
        Err(RouteError::Overlap),
        "not where the last one ran"
    );
    let next = boot.carve();
    let second = route.start(&slot, next).unwrap();
    assert_eq!((second.generation, second.region), (2, next));
    let slot = boot.ready(SERVICE);
    route.ready(&slot).unwrap();
    // Nothing was carried over, and the old run is no one now.
    assert_eq!((route.waiting(), route.open_requests()), (None, 0));
    let fresh = route.submit(client).unwrap();
    assert!(fresh > queued, "a number is never used again");
    assert_eq!(route.receive(first, fresh), Err(RouteError::StaleInstance));
    assert_eq!(route.stop(first), Err(RouteError::StaleInstance));
    route.receive(second, fresh).unwrap();
    assert_eq!(route.reply(second, fresh), Ok(client));

    // The events have a bounded room, and a lost one shows.
    let before = route.events().len();
    for _ in 0..ROUTE_EVENTS {
        route.pause(second, true).unwrap();
        route.pause(second, false).unwrap();
    }
    assert_eq!(route.events().len(), ROUTE_EVENTS);
    assert_eq!(route.lost_events() as usize, before + ROUTE_EVENTS);
    let last = route.events().last().unwrap().seq;
    route.drain_events();
    route.pause(second, true).unwrap();
    assert_eq!(route.events()[0].seq, last + route.lost_events() + 1);
}

#[test]
fn readiness_of_a_run_the_route_never_saw_opens_nothing() {
    let alloc = &mut AllocBudget::unlimited();
    let mut boot = Boot::new(3);
    let mut route = ServiceRoute::new(SERVICE, alloc).unwrap();
    let (client, region) = (boot.carve(), boot.carve());
    let slot = boot.start(SERVICE);
    let first = route.start(&slot, region).unwrap();
    // `init` replaces the run, and the kernel misses telling the route.
    boot.fault(SERVICE);
    boot.closed(SERVICE, region);
    boot.start(SERVICE);
    let newer = boot.ready(SERVICE);
    assert_ne!(newer.active_region_id, first.token);
    assert_eq!(route.ready(&newer), Err(RouteError::StaleInstance));
    assert_eq!(route.serving(), None);
    assert_eq!(route.submit(client), Err(RouteError::NotReady));
}

#[test]
fn a_delayed_close_cannot_retire_the_current_run() {
    let mut boot = Boot::new(4);
    let alloc = &mut AllocBudget::unlimited();
    let mut route = ServiceRoute::new(SERVICE, alloc).unwrap();
    let idle = boot.slot(SERVICE);
    let client = boot.carve();
    let mut stale = vec![idle];
    for generation in 1..=3 {
        let region = boot.carve();
        let slot = if generation == 2 {
            boot.init.start_service(SERVICE, boot.now, alloc).unwrap();
            boot.slot(SERVICE)
        } else {
            boot.start(SERVICE)
        };
        let run = route.start(&slot, region).unwrap();
        assert_eq!(run.generation, generation);
        route.ready(&boot.ready(SERVICE)).unwrap();
        route.stop(run).unwrap();
        let before = route.events().to_vec();
        for old in &stale {
            assert_eq!(route.closed(old), Err(RouteError::StaleInstance));
            assert_eq!(route.events(), before);
            assert_eq!(route.submit(client), Err(RouteError::NotReady));
        }
        let closed = if generation == 1 {
            boot.close(region);
            boot.init.stop_service(SERVICE, boot.now, alloc).unwrap();
            boot.slot(SERVICE)
        } else {
            boot.fault(SERVICE);
            boot.closed(SERVICE, region)
        };
        route.closed(&closed).unwrap();
        stale.push(closed);
    }
}

#[test]
fn matching_generation_alone_cannot_close_or_replace_a_run() {
    let mut boot = Boot::new(6);
    let mut other = Boot::new(7);
    let mut route = ServiceRoute::new(SERVICE, &mut AllocBudget::unlimited()).unwrap();
    let region = boot.carve();
    let run = route.start(&boot.start(SERVICE), region).unwrap();
    route.stop(run).unwrap();
    boot.fault(SERVICE);
    let closed = boot.closed(SERVICE, region);

    // The same per-service start count, but another service started first.
    other.start(OTHER);
    let elsewhere = other.carve();
    let different = other.start(SERVICE);
    assert_eq!(different.start_count, run.generation);
    assert_ne!(different.active_region_id, run.token);
    other.fault(SERVICE);
    let wrong_close = other.closed(SERVICE, elsewhere);
    let before = route.events().to_vec();
    assert_eq!(route.closed(&wrong_close), Err(RouteError::StaleInstance));
    assert_eq!(route.events(), before);
    route.closed(&closed).unwrap();

    let next = boot.carve();
    let before = route.events().to_vec();
    let wrong_start = other.start(SERVICE);
    assert_eq!(
        route.start(&wrong_start, next),
        Err(RouteError::StaleInstance)
    );
    assert_eq!(route.events(), before);
    let replacement = route.start(&boot.start(SERVICE), next).unwrap();
    assert_eq!(replacement.generation, 2);
}

#[test]
fn neither_an_old_start_nor_an_old_child_can_return_after_two_stops() {
    let mut boot = Boot::new(5);
    let mut route = ServiceRoute::new(SERVICE, &mut AllocBudget::unlimited()).unwrap();
    let first = boot.start(SERVICE);
    let original = boot.carve();
    for i in 0..2 {
        let slot = if i == 0 { first } else { boot.start(SERVICE) };
        let region = if i == 0 { original } else { boot.carve() };
        let run = route.start(&slot, region).unwrap();
        boot.fault(SERVICE);
        route.stop(run).unwrap();
        route.closed(&boot.closed(SERVICE, region)).unwrap();
    }
    boot.start(OTHER);
    let client = boot.carve();
    let next = boot.carve();
    let third = boot.start(SERVICE);
    let before = route.events().to_vec();
    assert_eq!(route.start(&first, next), Err(RouteError::StaleInstance));
    assert_eq!(route.start(&third, original), Err(RouteError::Overlap));
    assert_eq!(route.events(), before);
    let run = route.start(&third, next).unwrap();
    assert_eq!(run.generation, 3);
    route.ready(&boot.ready(SERVICE)).unwrap();
    let fresh = route.submit(client).unwrap();
    route.receive(run, fresh).unwrap();
    assert_eq!(route.reply(run, fresh), Ok(client));
}

#[test]
fn first_breath_runs_the_supervised_route_across_all_simulated_profiles() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fos-nucleus-region"))
        .args(["first-breath", "--self-test"])
        .current_dir(root)
        .output()
        .expect("run the First Breath simulator and correlator");
    assert!(
        out.status.success(),
        "First Breath matrix ({}):\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// A defect the campaign must notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Defect {
    /// An instance that is no longer ready still reaches the disk.
    StaleDispatch,
    /// So does a suspended one.
    PausedDispatch,
    /// A request that may have reached the disk is told as not performed.
    HidesDispatch,
    /// The next instance quietly makes an uncertain request again.
    Replay,
    /// A request is accepted while nothing is ready.
    EarlyRequest,
    /// One client is never told how its request ended.
    ForgetsEnd,
}

/// One run of the service. It goes on trying after it was stopped.
#[derive(Clone, Copy)]
struct Server {
    instance: Instance,
    /// Its own authority, which dies with its region.
    grant: HandleValue,
    taken: Option<(RequestId, bool)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    replied: u32,
    replied_without_disk: u32,
    never_received: u32,
    received_only: u32,
    uncertain: u32,
    not_ready: u32,
    paused: u32,
    stale: u32,
    readiness_lost: u32,
    restarts: u32,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Life {
    Closed,
    Starting,
    Ready,
    Draining,
}

struct World {
    boot: Boot,
    route: ServiceRoute,
    defect: Option<Defect>,
    random: u64,
    client: RegionId,
    life: Life,
    paused: bool,
    server: Option<Server>,
    gone: Vec<Server>,
    /// What was really done: the request, and who did it.
    disk: Vec<(RequestId, Instance)>,
    received: BTreeMap<RequestId, Instance>,
    made: Vec<RequestId>,
    told: BTreeMap<RequestId, RequestEnd>,
    replay: Vec<RequestId>,
    events: u64,
    generation: u32,
    seen: Seen,
}

impl World {
    fn new(seed: u64, defect: Option<Defect>) -> Self {
        let mut boot = Boot::new(seed);
        let client = boot.carve();
        Self {
            boot,
            route: ServiceRoute::new(SERVICE, &mut AllocBudget::unlimited()).unwrap(),
            defect,
            random: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            client,
            life: Life::Closed,
            paused: false,
            server: None,
            gone: Vec::new(),
            disk: Vec::new(),
            received: BTreeMap::new(),
            made: Vec::new(),
            told: BTreeMap::new(),
            replay: Vec::new(),
            events: 0,
            generation: 0,
            seen: Seen::default(),
        }
    }

    fn below(&mut self, n: u64) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % n
    }

    fn tell(&mut self, id: RequestId, end: RequestEnd) -> Result<(), String> {
        match self.told.insert(id, end) {
            None => Ok(()),
            Some(old) => Err(format!("{id:?} told {old:?}, then {end:?}")),
        }
    }

    /// The disk does it, and only here. Whether it was allowed to is judged
    /// against what this file knows, not against the route.
    fn write(&mut self, id: RequestId, by: Instance) -> Result<(), String> {
        let live = self.server.map(|server| server.instance);
        if live != Some(by) || self.life != Life::Ready || self.paused {
            return Err(format!("{id:?} reached the disk through {by:?}"));
        }
        if self.received.get(&id) != Some(&by) {
            return Err(format!("{id:?} was not given to {by:?}"));
        }
        if self.disk.iter().any(|(old, _)| *old == id) {
            return Err(format!("{id:?} was done twice"));
        }
        self.disk.push((id, by));
        Ok(())
    }

    fn ask(&mut self) -> Result<(), String> {
        match self.route.submit(self.client) {
            Ok(id) if self.life == Life::Ready => self.made.push(id),
            Ok(id) => return Err(format!("{id:?} accepted by no one")),
            Err(RouteError::NotReady) if self.life != Life::Ready => {
                self.seen.not_ready += 1;
                if self.defect == Some(Defect::EarlyRequest) {
                    self.made.push(RequestId(u64::MAX - self.made.len() as u64));
                }
            }
            Err(RouteError::Full) if self.route.open_requests() == ROUTE_REQUESTS => {}
            Err(e) => return Err(format!("submit: {e:?}")),
        }
        Ok(())
    }

    /// One thing the live instance does, or tries while it is suspended.
    fn serve(&mut self) -> Result<(), String> {
        let Some(mut server) = self.server else {
            return Ok(());
        };
        let by = server.instance;
        let result = match server.taken {
            None => {
                let Some(id) = self.route.waiting() else {
                    return Ok(());
                };
                let got = self.route.receive(by, id);
                if got.is_ok() {
                    self.received.insert(id, by);
                    server.taken = Some((id, false));
                }
                got
            }
            Some((id, false)) if self.below(4) != 0 => {
                let mut got = self.route.dispatch(by, id);
                if self.defect == Some(Defect::PausedDispatch) && got == Err(RouteError::Paused) {
                    got = Ok(());
                }
                if got.is_ok() {
                    self.write(id, by)?;
                    server.taken = Some((id, true));
                }
                got
            }
            Some((id, sent)) => {
                let got = self.route.reply(by, id);
                if got == Ok(self.client) {
                    self.tell(id, RequestEnd::Replied)?;
                    self.seen.replied += 1;
                    self.seen.replied_without_disk += u32::from(!sent);
                    server.taken = None;
                }
                got.map(|_| ())
            }
        };
        self.server = Some(server);
        match result {
            Ok(()) if !self.paused => Ok(()),
            Err(RouteError::Paused) if self.paused => {
                self.seen.paused += 1;
                Ok(())
            }
            Err(RouteError::NotReady) if self.life == Life::Starting => Ok(()),
            other => Err(format!("serve: {other:?}")),
        }
    }

    /// An instance that was stopped tries to go on where it was.
    fn haunt(&mut self) -> Result<(), String> {
        if self.gone.is_empty() {
            return Ok(());
        }
        let at = self.below(self.gone.len() as u64) as usize;
        let old = self.gone[at];
        let any = self.made.last().copied();
        for id in old.taken.map(|(id, _)| id).into_iter().chain(any) {
            let refused = |e| matches!(e, RouteError::StaleInstance | RouteError::NotReady);
            let receive = self.route.receive(old.instance, id);
            let mut dispatch = self.route.dispatch(old.instance, id);
            if self.defect == Some(Defect::StaleDispatch) {
                dispatch = Ok(());
            }
            if dispatch.is_ok() {
                self.write(id, old.instance)?;
            }
            let reply = self.route.reply(old.instance, id).map(|_| ());
            for got in [receive, dispatch, reply] {
                if !got.is_err_and(refused) {
                    return Err(format!("{:?} still works: {got:?}", old.instance));
                }
            }
            self.seen.stale += 1;
        }
        Ok(())
    }

    fn crash(&mut self) -> Result<(), String> {
        let Some(server) = self.server.take() else {
            return Ok(());
        };
        self.seen.readiness_lost += u32::from(self.life == Life::Starting);
        self.boot.fault(SERVICE);
        let ends = self.route.stop(server.instance);
        let ends = ends.map_err(|e| format!("stop: {e:?}"))?;
        for (n, ended) in ends.into_iter().flatten().enumerate() {
            let Ended {
                id,
                client,
                mut end,
            } = ended;
            if client != self.client {
                return Err(format!("{id:?} belongs to {client:?}"));
            }
            if self.defect == Some(Defect::ForgetsEnd) && n == 0 {
                continue;
            }
            if end == RequestEnd::Uncertain {
                self.replay.push(id);
                if self.defect == Some(Defect::HidesDispatch) {
                    end = RequestEnd::NotPerformed;
                }
            }
            match end {
                RequestEnd::Uncertain => self.seen.uncertain += 1,
                _ if self.received.contains_key(&id) => self.seen.received_only += 1,
                _ => self.seen.never_received += 1,
            }
            self.tell(id, end)?;
        }
        self.life = Life::Draining;
        self.paused = false;
        self.gone.push(server);
        Ok(())
    }

    /// The supervisor's next step with an instance that is not ready.
    fn supervise(&mut self) -> Result<(), String> {
        let alloc = &mut AllocBudget::unlimited();
        match self.life {
            Life::Ready => {}
            Life::Draining => {
                let old = *self.gone.last().unwrap();
                let slot = self.boot.closed(SERVICE, old.instance.region);
                self.route
                    .closed(&slot)
                    .map_err(|e| format!("closed: {e:?}"))?;
                if self
                    .boot
                    .regions
                    .step(RegionOp::Read(old.grant), alloc)
                    .is_ok()
                {
                    return Err(format!("{:?} kept its authority", old.instance));
                }
                self.life = Life::Closed;
            }
            Life::Closed => {
                let slot = self.boot.start(SERVICE);
                let region = self.boot.carve();
                let instance = self.route.start(&slot, region);
                let instance = instance.map_err(|e| format!("start: {e:?}"))?;
                if instance.generation != self.generation + 1 {
                    return Err(format!("{instance:?} after {}", self.generation));
                }
                self.seen.restarts += u32::from(self.generation != 0);
                self.generation = instance.generation;
                let grant = self.boot.regions.step(RegionOp::Create(region, 1), alloc);
                let Ok(RegionReply::Handle(grant)) = grant else {
                    return Err(format!("grant: {grant:?}"));
                };
                self.server = Some(Server {
                    instance,
                    grant,
                    taken: None,
                });
                self.life = Life::Starting;
            }
            Life::Starting => {
                let slot = self.boot.ready(SERVICE);
                self.route
                    .ready(&slot)
                    .map_err(|e| format!("ready: {e:?}"))?;
                self.life = Life::Ready;
                if self.defect == Some(Defect::Replay)
                    && let (Some(id), Some(server)) = (self.replay.pop(), self.server)
                {
                    self.received.insert(id, server.instance);
                    self.write(id, server.instance)?;
                }
            }
        }
        Ok(())
    }

    fn pause(&mut self) -> Result<(), String> {
        let Some(server) = self.server.filter(|_| self.life == Life::Ready) else {
            return Ok(());
        };
        self.paused = !self.paused;
        self.route
            .pause(server.instance, self.paused)
            .map_err(|e| format!("pause: {e:?}"))
    }

    /// The route's own record says what this file saw, with nothing missing.
    fn audit(&mut self) -> Result<(), String> {
        for event in self.route.events() {
            self.events += 1;
            if event.seq != self.events {
                return Err(format!("event {} after {}", event.seq, self.events - 1));
            }
            let Some(id) = event.request else { continue };
            let by = self.received.get(&id).map(|by| (by.generation, by.region));
            let agrees = match event.kind {
                RouteEventKind::Submit => self.made.contains(&id),
                RouteEventKind::Receive => by == Some((event.generation, event.region)),
                RouteEventKind::Dispatch => self.disk.iter().any(|(done, by)| {
                    (*done, by.generation, by.region) == (id, event.generation, event.region)
                }),
                RouteEventKind::End(end) => self.told.get(&id) == Some(&end),
                _ => false,
            };
            if !agrees {
                return Err(format!("{event:?} is not what happened"));
            }
        }
        self.route.drain_events();
        (self.route.lost_events() == 0)
            .then_some(())
            .ok_or_else(|| "events lost".into())
    }

    fn run(mut self, steps: usize) -> Result<Seen, String> {
        for _ in 0..steps {
            match self.below(16) {
                0..=3 => self.ask()?,
                4..=9 => self.serve()?,
                10 => self.pause()?,
                11 | 12 => self.haunt()?,
                13 if self.below(3) == 0 => self.crash()?,
                _ => self.supervise()?,
            }
            self.audit()?;
        }
        // Whoever still waits is told now.
        self.crash()?;
        self.audit()?;
        for id in &self.made {
            let done = self.disk.iter().filter(|(old, _)| old == id).count();
            let honest = match self.told.get(id) {
                Some(RequestEnd::Replied) => done <= 1,
                Some(RequestEnd::NotPerformed) => done == 0,
                Some(RequestEnd::Uncertain) => done == 1,
                None => false,
            };
            if !honest {
                return Err(format!("{id:?}: told {:?}, done {done}", self.told.get(id)));
            }
        }
        if self.told.len() != self.made.len() || self.disk.len() > self.made.len() {
            return Err("more answers or writes than requests".into());
        }
        Ok(self.seen)
    }
}

#[test]
fn every_client_is_told_the_truth_under_crashes_pauses_and_restarts() {
    const SEEDS: u64 = 300;
    let mut all = Seen::default();
    for seed in 1..=SEEDS {
        let seen = World::new(seed, None).run(400);
        let seen = seen.unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        all.replied += seen.replied;
        all.replied_without_disk += seen.replied_without_disk;
        all.never_received += seen.never_received;
        all.received_only += seen.received_only;
        all.uncertain += seen.uncertain;
        all.not_ready += seen.not_ready;
        all.paused += seen.paused;
        all.stale += seen.stale;
        all.readiness_lost += seen.readiness_lost;
        all.restarts += seen.restarts;
    }
    println!("{all:?}");
    // Nothing above is true for want of trying.
    let Seen {
        replied,
        replied_without_disk,
        never_received,
        received_only,
        uncertain,
        not_ready,
        paused,
        stale,
        readiness_lost,
        restarts,
    } = all;
    for (what, count) in [
        ("replied", replied),
        ("replied without the disk", replied_without_disk),
        ("never received", never_received),
        ("received only", received_only),
        ("uncertain", uncertain),
        ("not ready", not_ready),
        ("paused", paused),
        ("stale", stale),
        ("readiness lost", readiness_lost),
        ("restarts", restarts),
    ] {
        assert!(count >= 50, "{what}: {count}");
    }
}

#[test]
fn the_campaign_notices_each_defect() {
    for defect in [
        Defect::StaleDispatch,
        Defect::PausedDispatch,
        Defect::HidesDispatch,
        Defect::Replay,
        Defect::EarlyRequest,
        Defect::ForgetsEnd,
    ] {
        let caught = (1..=50).filter_map(|seed| World::new(seed, Some(defect)).run(400).err());
        let caught: Vec<String> = caught.collect();
        println!("{defect:?}: {} of 50, {:?}", caught.len(), caught.first());
        assert!(caught.len() >= 10, "{defect:?}: {}", caught.len());
    }
}
