//! Unix host operations on resources already opened by the embedding.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::{fs::FileExt, net::UnixDatagram, process::ExitStatusExt};
use std::process::Child;
use std::time::{Duration, Instant};

use fos_seam::{
    Backend, Clock, Completion, Entropy, Evidence, Exit, Failure, Hosted, Ipc, Message, Network,
    Process, Request, Storage,
};

pub struct Host {
    start: Instant,
    entropy: File,
}

impl Host {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            start: Instant::now(),
            entropy: File::open("/dev/urandom")?,
        })
    }
}

impl Backend for Host {
    type Origin = Hosted;
    type Cx = Request;
}

impl Clock for Host {
    fn now(&self) -> Evidence<Hosted, u64> {
        Evidence::hosted(
            self.start
                .elapsed()
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX),
        )
    }
}

impl Entropy for Host {
    fn fill(&mut self, cx: &Request, output: &mut [u8]) -> Completion<Self, ()> {
        Evidence::hosted(cx.dispatch(output.len(), || {
            self.entropy
                .read_exact(output)
                .map_err(|_| Failure::Unavailable)
        }))
    }
}

impl Storage for Host {
    type File = File;

    fn read_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        dst: &mut [u8],
    ) -> Completion<Self, usize> {
        Evidence::hosted(cx.dispatch(dst.len(), || {
            file.read_at(dst, offset).map_err(|_| Failure::Unavailable)
        }))
    }

    fn write_at(
        &mut self,
        cx: &Request,
        file: &File,
        offset: u64,
        src: &[u8],
    ) -> Completion<Self, usize> {
        Evidence::hosted(cx.dispatch(src.len(), || {
            file.write_at(src, offset).map_err(|_| Failure::Unknown)
        }))
    }

    fn sync(&mut self, cx: &Request, file: &File) -> Completion<Self, ()> {
        Evidence::hosted(cx.dispatch(0, || file.sync_all().map_err(|_| Failure::Unknown)))
    }
}

pub struct Stream(TcpStream);

impl Stream {
    pub fn new(socket: TcpStream, timeout: Duration) -> io::Result<Self> {
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Self(socket))
    }
}

impl Network for Host {
    type Connection = Stream;

    fn send(&mut self, cx: &Request, peer: &Stream, src: &[u8]) -> Completion<Self, usize> {
        Evidence::hosted(cx.dispatch(src.len(), || {
            (&peer.0).write(src).map_err(|_| Failure::Unknown)
        }))
    }

    fn receive(&mut self, cx: &Request, peer: &Stream, dst: &mut [u8]) -> Completion<Self, usize> {
        Evidence::hosted(cx.dispatch(dst.len(), || {
            (&peer.0).read(dst).map_err(|_| Failure::Unavailable)
        }))
    }
}

impl Process for Host {
    type Child = RefCell<Child>;
    type Outcome = Exit;

    fn poll_exit(&mut self, cx: &Request, child: &Self::Child) -> Completion<Self, Option<Exit>> {
        Evidence::hosted(cx.dispatch(0, || {
            let mut handle = child.try_borrow_mut().map_err(|_| Failure::Unavailable)?;
            let Some(status) = handle.try_wait().map_err(|_| Failure::Unavailable)? else {
                return Ok(None);
            };
            if let Some(code) = status.code() {
                return Ok(Some(Exit::Code(code)));
            }
            status
                .signal()
                .map(Exit::Signal)
                .map(Some)
                .ok_or(Failure::Unknown)
        }))
    }
}

/// An unshared, freshly connected socket for a single round trip.
pub struct Endpoint(Cell<Option<UnixDatagram>>);

impl Endpoint {
    pub fn new(socket: UnixDatagram, timeout: Duration) -> io::Result<Self> {
        socket.peer_addr()?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Self(Cell::new(Some(socket))))
    }
}

impl Ipc for Host {
    type Endpoint = Endpoint;
    type Frame = Message;

    fn call(
        &mut self,
        cx: &Request,
        endpoint: &Endpoint,
        request: Message,
    ) -> Completion<Self, Message> {
        Evidence::hosted(cx.dispatch(request.len(), || {
            let socket = endpoint.0.take().ok_or(Failure::Denied)?;
            if socket.send(&request).map_err(|_| Failure::Unknown)? != request.len() {
                return Err(Failure::Unknown);
            }
            // One extra byte distinguishes a valid frame from a truncated larger datagram.
            let mut buf = [0; size_of::<Message>() + 1];
            let n = socket.recv(&mut buf).map_err(|_| Failure::Unknown)?;
            buf[..n].try_into().map_err(|_| Failure::Unknown)
        }))
    }
}
