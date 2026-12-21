//! `RTM.07` / `RTM.01` (`fos-nfxov`): which running instance of a supervised
//! service may take a client's request, and what the client is told if that
//! instance stops first.
//!
//! Mechanism only. `init` decides when an instance starts, is ready and has
//! closed; the service speaks its own protocol in its own process; and nothing
//! here ever makes a request again. The kernel asks this route before it lets
//! an instance take a request, reach a device for it, or answer it.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::ROOT_REGION;
use crate::init_supervisor::{ServiceLifecycle, ServiceSlot};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::RegionId;

/// Requests one service may have open at once.
pub const ROUTE_REQUESTS: usize = 4;
/// Events held until they are drained. Later ones are counted as lost.
pub const ROUTE_EVENTS: usize = 64;

/// One run of the service: never the same value for two runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instance {
    /// 1 for the first run, and one more for each after it.
    pub generation: u32,
    /// `init`'s number for this run.
    pub token: u64,
    /// The region it really runs in.
    pub region: RegionId,
}

/// A request, numbered from 1 over the life of the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// Another service's slot, or one in the wrong state for this step.
    Supervisor,
    /// The last run has not closed, or this one is in a region it may not use.
    Overlap,
    /// No instance is ready to take a request.
    NotReady,
    /// A different run's identity or supervisor snapshot.
    StaleInstance,
    /// The instance is suspended.
    Paused,
    /// [`ROUTE_REQUESTS`] are open already.
    Full,
    /// The request is not open, or not at the stage before this one.
    WrongOrder,
    OutOfMemory,
}

/// How a request ended, for the client that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestEnd {
    /// The instance that took it answered it.
    Replied,
    /// The instance stopped before the request reached a device: nothing
    /// was done.
    NotPerformed,
    /// The instance stopped after the request may have reached a device and
    /// before it answered. Only the client can decide what to do now.
    Uncertain,
}

/// A request that a stop ended, for the kernel to tell its client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    pub id: RequestId,
    /// The region of the process that made it.
    pub client: RegionId,
    pub end: RequestEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteEventKind {
    Start,
    Ready,
    Pause,
    Resume,
    Submit,
    Receive,
    /// The kernel is about to reach a device for the request.
    Dispatch,
    End(RequestEnd),
    Stop,
    Closed,
}

/// Metadata of one step: never a byte of the request or its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteEvent {
    /// From 1, without gaps: a lost event leaves one.
    pub seq: u64,
    pub kind: RouteEventKind,
    pub generation: u32,
    pub region: RegionId,
    pub request: Option<RequestId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Closed,
    Starting,
    Ready { paused: bool },
    Draining,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Submitted,
    Received,
    Dispatched,
}

#[derive(Clone, Copy, Debug)]
struct Open {
    id: RequestId,
    client: RegionId,
    stage: Stage,
}

/// The way to one supervised service.
#[derive(Debug)]
pub struct ServiceRoute {
    service: u64,
    phase: Phase,
    /// The last run started, live or not.
    instance: Option<Instance>,
    open: [Option<Open>; ROUTE_REQUESTS],
    requests: u64,
    events: FallibleVec<RouteEvent>,
    /// Events so far, the lost ones too.
    seq: u64,
    lost: u64,
}

impl ServiceRoute {
    /// A route to `service`, with no instance yet.
    pub fn new(service: u64, budget: &mut AllocBudget) -> Result<Self, RouteError> {
        Ok(Self {
            service,
            phase: Phase::Closed,
            instance: None,
            open: [None; ROUTE_REQUESTS],
            requests: 0,
            events: FallibleVec::try_with_capacity(ROUTE_EVENTS, budget)
                .map_err(|_| RouteError::OutOfMemory)?,
            seq: 0,
            lost: 0,
        })
    }

    pub const fn service_id(&self) -> u64 {
        self.service
    }

    /// `init` started a run of the service, which is in `region`. It takes no
    /// request yet.
    pub fn start(&mut self, slot: &ServiceSlot, region: RegionId) -> Result<Instance, RouteError> {
        self.supervised(slot, ServiceLifecycle::Starting)?;
        let old = self.instance;
        if self.phase != Phase::Closed
            || region == ROOT_REGION
            || slot.active_instances != 1
            || slot.active_region_id == 0
            // RegionRuntime appends children. Intervening services can
            // consume IDs, but a retired child cannot become fresh again.
            || old.is_some_and(|old| region <= old.region)
        {
            return Err(RouteError::Overlap);
        }
        let generation = old.map_or(0, |old| old.generation).checked_add(1);
        if generation != Some(slot.start_count)
            || slot.retired_region_id != old.map_or(0, |old| old.token)
            || old.is_some_and(|old| slot.active_region_id <= old.token)
        {
            return Err(RouteError::StaleInstance);
        }
        let instance = Instance {
            generation: slot.start_count,
            token: slot.active_region_id,
            region,
        };
        self.instance = Some(instance);
        self.phase = Phase::Starting;
        self.record(RouteEventKind::Start, None);
        Ok(instance)
    }

    /// `init` accepted that run's readiness: from now on it takes requests.
    pub fn ready(&mut self, slot: &ServiceSlot) -> Result<(), RouteError> {
        self.supervised(slot, ServiceLifecycle::Ready)?;
        if self.phase != Phase::Starting {
            return Err(RouteError::Supervisor);
        }
        if slot.active_instances != 1 || !self.matches_run(slot.start_count, slot.active_region_id)
        {
            return Err(RouteError::StaleInstance);
        }
        self.phase = Phase::Ready { paused: false };
        self.record(RouteEventKind::Ready, None);
        Ok(())
    }

    /// The instance is suspended, or runs again. Requests may be made
    /// meanwhile, and wait.
    pub fn pause(&mut self, by: Instance, paused: bool) -> Result<(), RouteError> {
        let Phase::Ready { paused: was } = self.phase else {
            return Err(RouteError::NotReady);
        };
        if self.instance != Some(by) {
            return Err(RouteError::StaleInstance);
        }
        if was != paused {
            self.phase = Phase::Ready { paused };
            self.record(
                if paused {
                    RouteEventKind::Pause
                } else {
                    RouteEventKind::Resume
                },
                None,
            );
        }
        Ok(())
    }

    /// Open a request from the process in `client`. Refused, and nothing is
    /// kept, while no instance is ready.
    pub fn submit(&mut self, client: RegionId) -> Result<RequestId, RouteError> {
        if !matches!(self.phase, Phase::Ready { .. }) {
            return Err(RouteError::NotReady);
        }
        // A service cannot be its own client.
        if self.instance.is_none_or(|run| run.region == client) {
            return Err(RouteError::Overlap);
        }
        let free = self.open.iter_mut().find(|open| open.is_none());
        let place = free.ok_or(RouteError::Full)?;
        let id = RequestId(self.requests.checked_add(1).ok_or(RouteError::Full)?);
        *place = Some(Open {
            id,
            client,
            stage: Stage::Submitted,
        });
        self.requests = id.0;
        self.record(RouteEventKind::Submit, Some(id));
        Ok(id)
    }

    /// The instance takes the request.
    pub fn receive(&mut self, by: Instance, id: RequestId) -> Result<(), RouteError> {
        self.advance(by, id, Stage::Submitted, Stage::Received)?;
        self.record(RouteEventKind::Receive, Some(id));
        Ok(())
    }

    /// The instance asks to reach a device for the request, once. The kernel
    /// calls this first and touches the device only on `Ok`, so a stop in
    /// between is told as uncertain, never as nothing done.
    pub fn dispatch(&mut self, by: Instance, id: RequestId) -> Result<(), RouteError> {
        self.advance(by, id, Stage::Received, Stage::Dispatched)?;
        self.record(RouteEventKind::Dispatch, Some(id));
        Ok(())
    }

    /// The instance answers a request that it took, whether or not it needed a
    /// device. Returns the client's region.
    pub fn reply(&mut self, by: Instance, id: RequestId) -> Result<RegionId, RouteError> {
        self.running(by)?;
        let place = self.place(id)?;
        let open = place.filter(|open| open.stage != Stage::Submitted);
        let client = open.ok_or(RouteError::WrongOrder)?.client;
        *place = None;
        self.record(RouteEventKind::End(RequestEnd::Replied), Some(id));
        Ok(client)
    }

    /// The instance stops, for whatever reason: from here on it can do
    /// nothing. Every open request ends, and its client is to be told how.
    pub fn stop(&mut self, by: Instance) -> Result<[Option<Ended>; ROUTE_REQUESTS], RouteError> {
        if !matches!(self.phase, Phase::Starting | Phase::Ready { .. }) {
            return Err(RouteError::NotReady);
        }
        if self.instance != Some(by) {
            return Err(RouteError::StaleInstance);
        }
        self.phase = Phase::Draining;
        self.record(RouteEventKind::Stop, None);
        let mut open = core::mem::take(&mut self.open);
        // In the order they were made.
        open.sort_unstable_by_key(|open| open.map_or(u64::MAX, |open| open.id.0));
        Ok(open.map(|open| {
            let open = open?;
            let end = match open.stage {
                Stage::Submitted | Stage::Received => RequestEnd::NotPerformed,
                Stage::Dispatched => RequestEnd::Uncertain,
            };
            self.record(RouteEventKind::End(end), Some(open.id));
            Some(Ended {
                id: open.id,
                client: open.client,
                end,
            })
        }))
    }

    /// `init` saw the stopped run's region close. Another run may start.
    pub fn closed(&mut self, slot: &ServiceSlot) -> Result<(), RouteError> {
        let gone = matches!(
            slot.state,
            ServiceLifecycle::Closed | ServiceLifecycle::Stopped
        );
        if !gone || slot.manifest.service_id != self.service || self.phase != Phase::Draining {
            return Err(RouteError::Supervisor);
        }
        if slot.active_instances != 0
            || slot.active_region_id != 0
            || !self.matches_run(slot.start_count, slot.retired_region_id)
        {
            return Err(RouteError::StaleInstance);
        }
        self.phase = Phase::Closed;
        self.record(RouteEventKind::Closed, None);
        Ok(())
    }

    /// The instance that takes requests now.
    pub fn serving(&self) -> Option<Instance> {
        self.instance
            .filter(|_| matches!(self.phase, Phase::Ready { .. }))
    }

    /// The oldest request that waits to be received.
    pub fn waiting(&self) -> Option<RequestId> {
        let open = self.open.iter().flatten();
        let waits = open.filter(|open| open.stage == Stage::Submitted);
        waits.map(|open| open.id).min()
    }

    /// Requests not ended yet.
    pub fn open_requests(&self) -> usize {
        self.open.iter().flatten().count()
    }

    pub fn events(&self) -> &[RouteEvent] {
        self.events.as_slice()
    }

    /// Events that found no room since the route was made. If this is not
    /// zero, the events cannot show who did what.
    pub const fn lost_events(&self) -> u64 {
        self.lost
    }

    /// Make room for more events once these are written out.
    pub fn drain_events(&mut self) {
        self.events.clear();
    }

    fn supervised(&self, slot: &ServiceSlot, state: ServiceLifecycle) -> Result<(), RouteError> {
        (slot.manifest.service_id == self.service && slot.state == state)
            .then_some(())
            .ok_or(RouteError::Supervisor)
    }

    fn matches_run(&self, generation: u32, token: u64) -> bool {
        self.instance
            .is_some_and(|run| run.generation == generation && run.token == token)
    }

    /// `by` is the instance that takes requests, and is not suspended.
    fn running(&self, by: Instance) -> Result<(), RouteError> {
        if self.instance != Some(by) {
            return Err(RouteError::StaleInstance);
        }
        match self.phase {
            Phase::Ready { paused: false } => Ok(()),
            Phase::Ready { paused: true } => Err(RouteError::Paused),
            _ => Err(RouteError::NotReady),
        }
    }

    fn place(&mut self, id: RequestId) -> Result<&mut Option<Open>, RouteError> {
        let mut places = self.open.iter_mut();
        places
            .find(|open| open.is_some_and(|open| open.id == id))
            .ok_or(RouteError::WrongOrder)
    }

    fn advance(
        &mut self,
        by: Instance,
        id: RequestId,
        from: Stage,
        to: Stage,
    ) -> Result<(), RouteError> {
        self.running(by)?;
        match self.place(id)? {
            Some(open) if open.stage == from => open.stage = to,
            _ => return Err(RouteError::WrongOrder),
        }
        Ok(())
    }

    fn record(&mut self, kind: RouteEventKind, request: Option<RequestId>) {
        self.seq = self.seq.saturating_add(1);
        let (generation, region) = self
            .instance
            .map_or((0, ROOT_REGION), |run| (run.generation, run.region));
        let event = RouteEvent {
            seq: self.seq,
            kind,
            generation,
            region,
            request,
        };
        // The room was reserved when the route was made.
        if self.events.len() >= ROUTE_EVENTS
            || self
                .events
                .try_push(event, &mut AllocBudget::unlimited())
                .is_err()
        {
            self.lost = self.lost.saturating_add(1);
        }
    }
}
