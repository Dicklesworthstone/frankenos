//! Small deterministic service resources for the first shared contract.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use fos_seam::{
    Backend, Clock, Completion, Entropy, Evidence, Exit, Failure, Ipc, Message, Network, Process,
    Request, Simulated, Storage,
};

pub struct Services {
    tick: u64,
    seed: u64,
}

impl Services {
    pub fn new(seed: u64) -> Self {
        Self { tick: 0, seed }
    }

    pub fn advance(&mut self) -> Result<(), Failure> {
        self.tick = self.tick.checked_add(1).ok_or(Failure::Exhausted)?;
        Ok(())
    }
}

impl Backend for Services {
    type Origin = Simulated;
    type Cx = Request;
}

impl Clock for Services {
    fn now(&self) -> Evidence<Simulated, u64> {
        Evidence::simulated(self.tick)
    }
}

impl Entropy for Services {
    fn fill(&mut self, cx: &Request, output: &mut [u8]) -> Completion<Self, ()> {
        Evidence::simulated(cx.dispatch(output.len(), || {
            // Deliberately predictable. Consume the same sequence across different fill sizes.
            for byte in output {
                self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (self.seed >> 56) as u8;
            }
            Ok(())
        }))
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

impl Storage for Services {
    type File = File;

    fn read_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        dst: &mut [u8],
    ) -> Completion<Self, usize> {
        Evidence::simulated(cx.dispatch(dst.len(), || {
            let offset = usize::try_from(offset).map_err(|_| Failure::Exhausted)?;
            let live = file.live.borrow();
            let src = live.get(offset..).unwrap_or_default();
            let count = dst.len().min(src.len());
            dst[..count].copy_from_slice(&src[..count]);
            Ok(count)
        }))
    }

    fn write_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        src: &[u8],
    ) -> Completion<Self, usize> {
        Evidence::simulated(cx.dispatch(src.len(), || {
            if src.is_empty() {
                return Ok(0);
            }
            let start = usize::try_from(offset).map_err(|_| Failure::Exhausted)?;
            let end = start
                .checked_add(src.len())
                .filter(|&n| n <= 1 << 20)
                .ok_or(Failure::Exhausted)?;
            let mut live = file.live.borrow_mut();
            if end > live.len() {
                live.resize(end, 0);
            }
            live[start..end].copy_from_slice(src);
            Ok(src.len())
        }))
    }

    fn sync(&mut self, cx: &Request, file: &File) -> Completion<Self, ()> {
        Evidence::simulated(cx.dispatch(0, || {
            file.durable.borrow_mut().clone_from(&file.live.borrow());
            Ok(())
        }))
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

impl Network for Services {
    type Connection = Stream;

    fn send(&mut self, cx: &Request, peer: &Stream, src: &[u8]) -> Completion<Self, usize> {
        Evidence::simulated(cx.dispatch(src.len(), || {
            if Rc::strong_count(&peer.outgoing) == 1 {
                return Err(Failure::Unavailable);
            }
            let mut queue = peer.outgoing.borrow_mut();
            let n = src.len().min(4096 - queue.len());
            if n == 0 && !src.is_empty() {
                return Err(Failure::Exhausted);
            }
            queue.extend(&src[..n]);
            Ok(n)
        }))
    }

    fn receive(&mut self, cx: &Request, peer: &Stream, dst: &mut [u8]) -> Completion<Self, usize> {
        Evidence::simulated(cx.dispatch(dst.len(), || {
            let mut queue = peer.incoming.borrow_mut();
            if queue.is_empty() && !dst.is_empty() && Rc::strong_count(&peer.incoming) > 1 {
                return Err(Failure::Unavailable);
            }
            let n = dst.len().min(queue.len());
            for (out, byte) in dst.iter_mut().zip(queue.drain(..n)) {
                *out = byte;
            }
            Ok(n)
        }))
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

impl Process for Services {
    type Child = Child;
    type Outcome = Exit;

    fn poll_exit(&mut self, cx: &Request, child: &Child) -> Completion<Self, Option<Exit>> {
        Evidence::simulated(cx.dispatch(0, || Ok(child.0.get())))
    }
}

type Responder = Box<dyn FnOnce(Message) -> Option<Message>>;
pub struct Endpoint(Cell<Option<Responder>>);

impl Endpoint {
    pub fn new(handler: impl FnOnce(Message) -> Option<Message> + 'static) -> Self {
        Self(Cell::new(Some(Box::new(handler))))
    }
}

impl Ipc for Services {
    type Endpoint = Endpoint;
    type Frame = Message;

    fn call(
        &mut self,
        cx: &Request,
        endpoint: &Self::Endpoint,
        request: Message,
    ) -> Completion<Self, Message> {
        Evidence::simulated(cx.dispatch(request.len(), || {
            let reply = endpoint.0.take().ok_or(Failure::Denied)?;
            reply(request).ok_or(Failure::Unknown)
        }))
    }
}
