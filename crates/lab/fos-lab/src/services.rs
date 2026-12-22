//! Small deterministic service resources for the first shared contract.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use crate::{Simulated, simulated};
pub use fos_reference::Payer;
use fos_reference::{Model, Op, Refusal, Reply, State, Ticket, Traffic};
use fos_seam::{
    Backend, Clock, Completion, Entropy, Evidence, Exit, Failure, Ipc, Message, Network, Pending,
    Process, Request, Storage, Submit,
};

// Only the adapter and its scheduler hold this binding. Never hold a borrow
// across a callback or expose a borrow guard to a caller.
type Binding<'m> = Rc<RefCell<&'m mut Model>>;

enum World<'m> {
    Standalone(u64),
    Bound(Binding<'m>, Payer),
}

pub struct Services<'m> {
    world: World<'m>,
    seed: u64,
}

pub struct LabTurn;

// Keep custody through the callback, including an unwind. The trusted driver
// must run even a cancelled job to collect its typed refusal.
struct Turn<'a, 'm> {
    backend: &'a mut Services<'m>,
    ticket: Option<(Binding<'m>, Ticket)>,
}

impl Drop for Turn<'_, '_> {
    fn drop(&mut self) {
        if let Some((model, id)) = self.ticket.take() {
            // Never panic while unwinding. The terminal record retains the fault.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop during unwind cannot propagate errors; model terminal record retains the fault"
            )]
            let _ = model.borrow_mut().step(Op::AbandonService(id));
        }
    }
}

pub struct Scheduled<'a, 'm, T, F> {
    job: Option<(Turn<'a, 'm>, &'a Request, F)>,
    result: Option<Completion<Services<'m>, T>>,
}

impl<'a, 'm: 'a, T, F> Submit<'a, Services<'m>, T, F> for LabTurn
where
    F: FnOnce(&mut Services<'m>, &Request) -> Completion<Services<'m>, T>,
{
    type Ticket = Scheduled<'a, 'm, T, F>;
    fn submit(&self, backend: &'a mut Services<'m>, cx: &'a Request, op: F) -> Self::Ticket {
        match backend.queue(cx) {
            Ok(ticket) => Scheduled {
                job: Some((Turn { backend, ticket }, cx, op)),
                result: None,
            },
            Err(reason) => Scheduled {
                job: None,
                result: Some(simulated(Err(reason))),
            },
        }
    }
}

impl<'m, T, F> Scheduled<'_, 'm, T, F>
where
    F: FnOnce(&mut Services<'m>, &Request) -> Completion<Services<'m>, T>,
{
    /// The driver can deliver a timer while the ticket borrows the backend.
    /// Sampling the clock neither runs the job nor consumes its completion.
    pub fn advance_to(&mut self, tick: u64) -> Result<(), Failure> {
        let (turn, _, _) = self.job.as_mut().ok_or(Failure::Denied)?;
        turn.backend.advance_to(tick)
    }

    /// Read-only observation for the lab's independent state checker.
    pub fn pending_state(&self) -> Option<State> {
        let (model, _) = self.job.as_ref()?.0.ticket.as_ref()?;
        Some(model.borrow().state().clone())
    }

    pub(crate) fn ticket_id(&self) -> Option<Ticket> {
        Some(self.job.as_ref()?.0.ticket.as_ref()?.1)
    }

    /// Only the selected simulation turn executes the job. Polling is observational.
    pub fn run(&mut self) {
        if let Some((mut turn, cx, op)) = self.job.take() {
            turn.backend.execute(cx, op, &mut self.result);
            // The callback can replace *backend. Its current world has no
            // authority over a ticket issued by the original one.
            if let Some((model, id)) = &turn.ticket {
                let result = model.borrow_mut().step(Op::FinishService(*id));
                assert_eq!(result, Ok(Reply::Done));
                turn.ticket = None;
            }
        }
    }
}

impl<'m, T, F> Pending<Simulated, T> for Scheduled<'_, 'm, T, F> {
    fn try_complete(self) -> Result<Completion<Services<'m>, T>, Self> {
        match self.result {
            Some(result) => Ok(result),
            None => Err(self),
        }
    }
}

fn refusal(reason: Refusal) -> Failure {
    match reason {
        Refusal::Exhausted => Failure::Exhausted,
        Refusal::Closing => Failure::Cancelled,
        _ => Failure::Denied,
    }
}

impl<'m> Services<'m> {
    /// Standalone seam fixture. Only the request's per-call ceiling applies.
    pub fn new(seed: u64) -> Self {
        Self {
            world: World::Standalone(0),
            seed,
        }
    }

    /// Share the world's clock and balances across calls, including scheduled work.
    pub fn metered(seed: u64, model: &'m mut Model, payer: Payer) -> Self {
        Self {
            world: World::Bound(Rc::new(RefCell::new(model)), payer),
            seed,
        }
    }

    fn queue(&self, cx: &Request) -> Result<Option<(Binding<'m>, Ticket)>, Failure> {
        cx.dispatch(0, || {
            let World::Bound(model, payer) = &self.world else {
                return Ok(None);
            };
            let reply = model.borrow_mut().step(Op::QueueService(*payer));
            match reply.map_err(refusal)? {
                Reply::Queued(id) => Ok(Some((Rc::clone(model), id))),
                _ => Err(Failure::Denied),
            }
        })
    }

    fn execute<T>(
        &mut self,
        cx: &Request,
        op: impl FnOnce(&mut Self, &Request) -> Completion<Self, T>,
        completion: &mut Option<Completion<Self, T>>,
    ) {
        // A callback can have effects before its first service call. Check
        // both fences before entering it, even on a previously admitted turn.
        if let Err(reason) = cx.dispatch(0, || self.charge(Traffic::ZERO)) {
            *completion = Some(simulated(Err(reason)));
            return;
        }
        // If the driver catches an unwind, a partially executed callback must
        // never look pending or be invoked again. The guard records the leak.
        *completion = Some(simulated(Err(Failure::Unknown)));
        *completion = Some(op(self, cx));
    }

    fn dispatch<T>(
        &mut self,
        cx: &Request,
        bytes: usize,
        op: impl FnOnce(&mut Self) -> Result<T, Failure>,
    ) -> Completion<Self, T> {
        simulated(cx.dispatch(bytes, || {
            // Check liveness before inspecting queue availability, file bounds
            // or endpoint state. Charge the actual transfer before mutation.
            self.charge(Traffic::ZERO)?;
            op(self)
        }))
    }

    fn charge(&mut self, amount: Traffic) -> Result<(), Failure> {
        let World::Bound(model, payer) = &mut self.world else {
            return Ok(());
        };
        let op = match *payer {
            Payer::Member(home) => Op::Charge(home, amount),
            Payer::Guest(frame) => Op::ChargeGuest(frame, amount),
        };
        match model.borrow_mut().step(op).map_err(refusal)? {
            Reply::Done => Ok(()),
            _ => Err(Failure::Denied),
        }
    }

    fn io(&mut self, bytes: usize) -> Result<(), Failure> {
        self.charge(Traffic {
            io_bytes: u64::try_from(bytes).map_err(|_| Failure::Exhausted)?,
            io_ops: 1,
            ..Traffic::ZERO
        })
    }

    fn network(&mut self, bytes: usize) -> Result<(), Failure> {
        self.charge(Traffic {
            network_bytes: u64::try_from(bytes).map_err(|_| Failure::Exhausted)?,
            ..Traffic::ZERO
        })
    }

    pub fn advance(&mut self) -> Result<(), Failure> {
        let next = self
            .now()
            .value()
            .checked_add(1)
            .ok_or(Failure::Exhausted)?;
        self.advance_to(next)
    }

    fn advance_to(&mut self, next: u64) -> Result<(), Failure> {
        match &mut self.world {
            World::Standalone(tick) if next >= *tick => {
                *tick = next;
                Ok(())
            }
            World::Standalone(_) => Err(Failure::Denied),
            World::Bound(model, _) => match model.borrow_mut().step(Op::AdvanceTo(next)) {
                Ok(Reply::Done) => Ok(()),
                _ => Err(Failure::Denied),
            },
        }
    }
}

impl Backend for Services<'_> {
    type Origin = Simulated;
    type Cx = Request;
}

impl Clock for Services<'_> {
    fn now(&self) -> Evidence<Simulated, u64> {
        simulated(match &self.world {
            World::Standalone(tick) => *tick,
            World::Bound(model, _) => model.borrow().state().now,
        })
    }
}

impl Entropy for Services<'_> {
    fn fill(&mut self, cx: &Request, output: &mut [u8]) -> Completion<Self, ()> {
        self.dispatch(cx, output.len(), |service| {
            // Deliberately predictable. Consume the same sequence across different fill sizes.
            for byte in output {
                service.seed = service
                    .seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1);
                *byte = (service.seed >> 56) as u8;
            }
            Ok(())
        })
    }
}

#[derive(Default)]
pub struct File {
    live: RefCell<Vec<u8>>,
    durable: RefCell<Vec<u8>>,
}

impl File {
    pub fn crash(&self) {
        self.live.borrow_mut().clone_from(&self.durable.borrow());
    }
}

impl Storage for Services<'_> {
    type File = File;

    fn read_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        dst: &mut [u8],
    ) -> Completion<Self, usize> {
        self.dispatch(cx, dst.len(), |service| {
            let offset = usize::try_from(offset).map_err(|_| Failure::Exhausted)?;
            let live = file.live.borrow();
            let src = live.get(offset..).unwrap_or_default();
            let count = dst.len().min(src.len());
            service.io(count)?;
            dst[..count].copy_from_slice(&src[..count]);
            Ok(count)
        })
    }

    fn write_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        src: &[u8],
    ) -> Completion<Self, usize> {
        self.dispatch(cx, src.len(), |service| {
            if src.is_empty() {
                service.io(0)?;
                return Ok(0);
            }
            let start = usize::try_from(offset).map_err(|_| Failure::Exhausted)?;
            let end = start
                .checked_add(src.len())
                .filter(|&n| n <= 1 << 20)
                .ok_or(Failure::Exhausted)?;
            service.io(src.len())?;
            let mut live = file.live.borrow_mut();
            if end > live.len() {
                live.resize(end, 0);
            }
            live[start..end].copy_from_slice(src);
            Ok(src.len())
        })
    }

    fn sync(&mut self, cx: &Request, file: &File) -> Completion<Self, ()> {
        self.dispatch(cx, 0, |service| {
            service.io(0)?;
            file.durable.borrow_mut().clone_from(&file.live.borrow());
            Ok(())
        })
    }
}

type Queue = Rc<RefCell<VecDeque<u8>>>;

pub struct Stream {
    incoming: Queue,
    outgoing: Queue,
}

impl Stream {
    pub fn pair() -> (Self, Self) {
        let a = Queue::default();
        let b = Queue::default();
        (
            Self {
                incoming: a.clone(),
                outgoing: b.clone(),
            },
            Self {
                incoming: b,
                outgoing: a,
            },
        )
    }
}

impl Network for Services<'_> {
    type Connection = Stream;

    fn send(&mut self, cx: &Request, peer: &Stream, src: &[u8]) -> Completion<Self, usize> {
        self.dispatch(cx, src.len(), |service| {
            if Rc::strong_count(&peer.outgoing) == 1 {
                return Err(Failure::Unavailable);
            }
            let mut queue = peer.outgoing.borrow_mut();
            let n = src.len().min(4096 - queue.len());
            if n == 0 && !src.is_empty() {
                return Err(Failure::Exhausted);
            }
            service.network(n)?;
            queue.extend(&src[..n]);
            Ok(n)
        })
    }

    fn receive(&mut self, cx: &Request, peer: &Stream, dst: &mut [u8]) -> Completion<Self, usize> {
        self.dispatch(cx, dst.len(), |service| {
            let mut queue = peer.incoming.borrow_mut();
            if queue.is_empty() && !dst.is_empty() && Rc::strong_count(&peer.incoming) > 1 {
                return Err(Failure::Unavailable);
            }
            let n = dst.len().min(queue.len());
            service.network(n)?;
            for (out, byte) in dst.iter_mut().zip(queue.drain(..n)) {
                *out = byte;
            }
            Ok(n)
        })
    }
}

#[derive(Default)]
pub struct Child(Cell<Option<Exit>>);

impl Child {
    pub fn finish(&self, status: Exit) -> Result<(), Failure> {
        if self.0.get().is_some() {
            return Err(Failure::Denied);
        }
        self.0.set(Some(status));
        Ok(())
    }
}

impl Process for Services<'_> {
    type Child = Child;
    type Outcome = Exit;

    fn poll_exit(&mut self, cx: &Request, child: &Child) -> Completion<Self, Option<Exit>> {
        self.dispatch(cx, 0, |_| Ok(child.0.get()))
    }
}

type Responder = Box<dyn FnOnce(Message) -> Option<Message>>;
pub struct Endpoint(Cell<Option<Responder>>);

impl Endpoint {
    pub fn new(handler: impl FnOnce(Message) -> Option<Message> + 'static) -> Self {
        Self(Cell::new(Some(Box::new(handler))))
    }
}

impl Ipc for Services<'_> {
    type Endpoint = Endpoint;
    type Frame = Message;

    fn call(
        &mut self,
        cx: &Request,
        endpoint: &Self::Endpoint,
        request: Message,
    ) -> Completion<Self, Message> {
        self.dispatch(cx, request.len(), |_| {
            let reply = endpoint.0.take().ok_or(Failure::Denied)?;
            reply(request).ok_or(Failure::Unknown)
        })
    }
}
