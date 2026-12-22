//! Unix host operations on resources already opened by the embedding.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::{fs::FileExt, net::UnixDatagram, process::ExitStatusExt};
use std::process::Child;
use std::time::{Duration, Instant};

use fos_seam::{
    Backend, Clock, Completion, Entropy, Evidence, Exit, Failure, Ipc, Message, Network, Pending,
    Process, Request, Storage, Submit,
};

/// Only the host adapter can mint this producer. Copying data grants no authority.
///
/// ```compile_fail,E0423
/// use fos_seam_hosted::Hosted;
/// let producer = Hosted(());
/// ```
///
/// ```compile_fail,E0308
/// use fos_lab::services::Services;
/// use fos_seam::{Clock, Evidence};
/// use fos_seam_hosted::Hosted;
/// let _: Evidence<Hosted, u64> = Services::new(1).now();
/// ```
///
/// ```compile_fail,E0599
/// use fos_lab::services::Services;
/// use fos_seam::{Clock, Evidence};
/// use fos_seam_hosted::Hosted;
/// let _: Evidence<Hosted, u64> = Evidence::hosted(*Services::new(1).now().value());
/// ```
///
/// A direct OS call cannot stand in for a service completion.
///
/// ```compile_fail,E0308
/// use fos_seam::Completion;
/// use fos_seam_hosted::Host;
/// fn bypass(file: &std::fs::File) -> Completion<Host, ()> {
///     file.sync_all()
/// }
/// ```
pub struct Hosted(());

fn hosted<T>(value: T) -> Evidence<Hosted, T> {
    Evidence::issue(&Hosted(()), value)
}

pub struct InFlight<'a, T>(Result<std::thread::ScopedJoinHandle<'a, Completion<Host, T>>, Failure>);

impl<T> Pending<Hosted, T> for InFlight<'_, T> {
    fn try_complete(self) -> Result<Completion<Host, T>, Self> {
        let worker = match self.0 {
            Err(reason) => return Ok(hosted(Err(reason))),
            Ok(worker) if worker.is_finished() => worker,
            Ok(worker) => return Err(Self(Ok(worker))),
        };
        match worker.join() {
            Ok(result) => Ok(result),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

impl<'job, 'env: 'job, T, F> Submit<'job, Host, T, F> for &'job std::thread::Scope<'job, 'env>
where
    T: Send + 'job,
    F: FnOnce(&mut Host, &Request) -> Completion<Host, T> + Send + 'job,
{
    type Ticket = InFlight<'job, T>;
    fn submit(&self, backend: &'job mut Host, cx: &'job Request, op: F) -> Self::Ticket {
        InFlight(cx.dispatch(0, || {
            std::thread::Builder::new()
                .spawn_scoped(self, move || {
                    // Cancellation can arrive between submission and worker entry.
                    // Never check again on return and mask a dispatched effect.
                    cx.dispatch(0, || Ok(op(backend, cx)))
                        .unwrap_or_else(|reason| hosted(Err(reason)))
                })
                .map_err(|_| Failure::Unavailable)
        }))
    }
}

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
        hosted(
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
        hosted(cx.dispatch(output.len(), || {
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
        hosted(cx.dispatch(dst.len(), || {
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
        hosted(cx.dispatch(src.len(), || {
            file.write_at(src, offset).map_err(|_| Failure::Unknown)
        }))
    }

    fn sync(&mut self, cx: &Request, file: &File) -> Completion<Self, ()> {
        hosted(cx.dispatch(0, || file.sync_all().map_err(|_| Failure::Unknown)))
    }
}

pub struct Stream(TcpStream);

impl Stream {
    pub fn new(socket: TcpStream, timeout: Duration) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Self(socket))
    }
}

impl Network for Host {
    type Connection = Stream;

    fn send(&mut self, cx: &Request, peer: &Stream, src: &[u8]) -> Completion<Self, usize> {
        hosted(cx.dispatch(src.len(), || {
            (&peer.0).write(src).map_err(|_| Failure::Unknown)
        }))
    }

    fn receive(&mut self, cx: &Request, peer: &Stream, dst: &mut [u8]) -> Completion<Self, usize> {
        hosted(cx.dispatch(dst.len(), || {
            (&peer.0).read(dst).map_err(|_| Failure::Unavailable)
        }))
    }
}

impl Process for Host {
    type Child = RefCell<Child>;
    type Outcome = Exit;

    fn poll_exit(&mut self, cx: &Request, child: &Self::Child) -> Completion<Self, Option<Exit>> {
        hosted(cx.dispatch(0, || {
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
        hosted(cx.dispatch(request.len(), || {
            let socket = endpoint.0.take().ok_or(Failure::Denied)?;
            // A queued frame predates our request and can never acknowledge it.
            // The single-use socket is exclusively owned, so consume and discard
            // any such frame (even an empty datagram) before sending anything.
            socket
                .set_nonblocking(true)
                .map_err(|_| Failure::Unavailable)?;
            match socket.recv(&mut [0]) {
                Ok(_) => return Err(Failure::Denied),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Failure::Unavailable),
            }
            socket
                .set_nonblocking(false)
                .map_err(|_| Failure::Unavailable)?;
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
