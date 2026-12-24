//! The Linux calls on a datagram socket over IPv4, decided once for every
//! embedding (`fos-no9pa`, plan §14.2). The sockets and what waits in them are
//! in a [`DatagramTable`]. The embedding says which of them a descriptor names,
//! and it alone can bring a datagram to another machine, if its policy lets it.
//!
//! A running Linux was asked about each rule and about their order, on its
//! loopback and with a network card. The questions and answers are in
//! `tests/linux_datagrams.txt`, and the test here lists every place where this
//! differs on purpose.

use super::calls::Program;
use super::file_calls::{MAX_PARTS, Part, parts_of};
use super::linux_abi::{
    Syscall,
    common::{
        af::{AF_INET, AF_UNSPEC},
        errno::{
            EACCES, EADDRINUSE, EADDRNOTAVAIL, EAFNOSUPPORT, EAGAIN, EBADF, ECONNREFUSED,
            EDESTADDRREQ, EFAULT, EINVAL, EMSGSIZE, ENETUNREACH, ENOMEM, ENOTCONN, EOPNOTSUPP,
            EPIPE,
        },
        msg::{MSG_CMSG_CLOEXEC, MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_TRUNC},
        msghdr::{
            MSGHDR_BYTES, MSGHDR_CONTROL, MSGHDR_CONTROLLEN, MSGHDR_FLAGS, MSGHDR_IOV,
            MSGHDR_IOVLEN, MSGHDR_NAME, MSGHDR_NAMELEN,
        },
        poll::{POLLERR, POLLHUP, POLLIN, POLLOUT},
    },
};
use crate::net_proto::{
    DATAGRAM_BYTES_WAITING, DATAGRAM_ON_WIRE, DATAGRAM_SOCKETS, Datagram, DatagramError,
    DatagramTable, EVERY_ADDRESS, Ended, Place, is_loopback,
};
use alloc::vec::Vec;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// The machine itself, as the address of nobody else.
pub const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// The bytes of an address of IPv4 (`struct sockaddr_in`, `ip(7)`): the family,
/// the port and the address, and eight that mean nothing.
const ADDRESS_BYTES: usize = 16;
/// The longest address of any family that a call takes.
pub const LONGEST_ADDRESS: usize = 128;
/// The most bytes that a datagram of IPv4 can carry (`udp(7)`).
const LARGEST: u64 = 65_507;

/// The unsupported part of a send. Audit the first use of each separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    Control,
    Cork,
}

impl Gap {
    /// Each name fits in a 16-byte Witness target.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Control => "sendmsg:control",
            Self::Cork => "datagram:more",
        }
    }
}

/// The datagram sockets of the zone whose program made the call.
pub trait Datagrams: Program {
    /// The sockets, and the budget for the memory that a call takes.
    fn state(&mut self) -> (&mut DatagramTable, &mut AllocBudget);

    /// The address of the machine's network card, if it has one.
    fn card(&self) -> Option<[u8; 4]>;

    /// A port for a socket whose program did not name one. A stranger who knows
    /// it can answer in a server's name, so nobody must be able to guess it.
    fn any_port(&mut self) -> u16;

    /// Send `data` from the card and its port `from` to another machine, if the
    /// program may. The inner error is what the program is told.
    fn send(&mut self, from: u16, to: Place, data: &[u8]) -> Result<Result<(), i64>, Self::Stop>;

    /// Bring in what has arrived at the card, without waiting for more. The inner
    /// error is for a card that fails.
    fn hear(&mut self) -> Result<Result<(), i64>, Self::Stop>;

    /// The program is about to see something that came from the address `from`.
    /// After an inner error it sees nothing, and the datagram waits on.
    fn before_read(&mut self, from: [u8; 4]) -> Result<Result<(), i64>, Self::Stop>;

    /// Whether the call may wait, so that the embedding makes it again once
    /// something is there if it returns `EAGAIN` now.
    fn waits(&self) -> bool;

    /// Write down that the program asked for `what`, and that Linux may do it and
    /// nothing here does. The answer is what the program is told.
    fn refuse(&mut self, what: Gap) -> Result<i64, Self::Stop>;
}

fn table<D: Datagrams>(calls: &mut D) -> &mut DatagramTable {
    calls.state().0
}

fn budget<D: Datagrams>(calls: &mut D) -> &mut AllocBudget {
    calls.state().1
}

/// What `call` on the socket `number` returns to the program, or `None` if it is
/// not of this group.
pub fn answer<D: Datagrams>(
    calls: &mut D,
    number: u64,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, D::Stop> {
    let address = (args[1], args[2]);
    let told = match call {
        Syscall::Bind => bind(calls, number, address)?,
        Syscall::Connect => connect(calls, number, address)?,
        Syscall::Getsockname => match table(calls).names(number) {
            Ok((own, _)) => write_address(calls, address, Some(own))?,
            Err(_) => Err(-EBADF),
        },
        Syscall::Getpeername => match table(calls).names(number) {
            Ok((_, peer @ Some(_))) => write_address(calls, address, peer)?,
            Ok((_, None)) => Err(-ENOTCONN),
            Err(_) => Err(-EBADF),
        },
        Syscall::Shutdown => Ok(shut_down(table(calls), number, args[1] as i32)),
        Syscall::Sendto => {
            let to = match args[4] {
                0 => Ok(None),
                va => read_address(calls, (va, args[5]))?.map(Some),
            };
            match to {
                Ok(to) => send(calls, number, to, &[(args[1], args[2])], args[3])?,
                Err(errno) => Err(errno),
            }
        }
        Syscall::Recvfrom => receive_from(calls, number, args)?,
        Syscall::Sendmsg => send_message(calls, number, args[1], args[2])?,
        Syscall::Recvmsg => receive_message(calls, number, args[1], args[2])?,
        _ => return Ok(None),
    };
    Ok(Some(told.unwrap_or_else(|errno| errno)))
}

/// What `read` and `readv` on the socket `number` return, for the `parts` of the
/// program's memory that they name. Without room for a byte they leave the
/// datagram there, unlike the other calls.
pub fn read<D: Datagrams>(calls: &mut D, number: u64, parts: &[Part]) -> Result<i64, D::Stop> {
    if parts.iter().all(|part| part.1 == 0) {
        return Ok(0);
    }
    let got = receive(calls, number, parts, 0)?;
    Ok(got.map_or_else(|errno| errno, |got| got.copied))
}

/// The same for `write`, which sends an empty datagram too, and for a `writev`
/// that has something to write.
pub fn write<D: Datagrams>(calls: &mut D, number: u64, parts: &[Part]) -> Result<i64, D::Stop> {
    let sent = send(calls, number, None, parts, 0)?;
    Ok(sent.unwrap_or_else(|errno| errno))
}

/// What `poll` reports about the socket `number`, whatever it was asked for.
pub fn events(table: &DatagramTable, number: u64) -> Result<u32, DatagramError> {
    let ended = table.ended(number)?;
    let mut events = POLLOUT;
    if ended.receive || table.first(number)?.is_some() {
        events |= POLLIN;
    }
    if table.is_refused(number)? {
        events |= POLLERR;
    }
    if ended.receive && ended.send {
        events |= POLLHUP;
    }
    Ok(events)
}

/// An address as a program gave it, which can be too short to be one.
struct Named {
    raw: [u8; LONGEST_ADDRESS],
    len: usize,
}

impl Named {
    fn family(&self) -> u16 {
        u16::from_le_bytes([self.raw[0], self.raw[1]])
    }

    fn place(&self) -> Place {
        let [_, _, high, low, a, b, c, d, ..] = self.raw;
        ([a, b, c, d], u16::from_be_bytes([high, low]))
    }
}

fn read_address<D: Datagrams>(
    calls: &mut D,
    (va, len): (u64, u64),
) -> Result<Result<Named, i64>, D::Stop> {
    let mut raw = [0; LONGEST_ADDRESS];
    let len = usize::try_from(len as i32).unwrap_or(usize::MAX);
    let Some(into) = raw.get_mut(..len) else {
        return Ok(Err(-EINVAL));
    };
    if len > 0
        && let Err(errno) = calls.read(va, into)?
    {
        return Ok(Err(errno));
    }
    Ok(Ok(Named { raw, len }))
}

/// Tell the program an address: as many of its bytes as fit in the space that
/// the word at `len_va` names, and there how many there are. Nobody has none.
fn write_address<D: Datagrams>(
    calls: &mut D,
    (va, len_va): (u64, u64),
    place: Option<Place>,
) -> Result<Result<i64, i64>, D::Stop> {
    let mut len = [0; 4];
    if let Err(errno) = calls.read(len_va, &mut len)? {
        return Ok(Err(errno));
    }
    let Ok(room) = usize::try_from(i32::from_le_bytes(len)) else {
        return Ok(Err(-EINVAL));
    };
    let len = match put_address(calls, va, room, place)? {
        Ok(len) => len,
        Err(errno) => return Ok(Err(errno)),
    };
    Ok(calls.write(len_va, &len.to_le_bytes())?.map(|()| 0))
}

/// Write what fits of an address into `room` bytes at `va`, and return how many
/// bytes it has.
fn put_address<D: Datagrams>(
    calls: &mut D,
    va: u64,
    room: usize,
    place: Option<Place>,
) -> Result<Result<u32, i64>, D::Stop> {
    let Some((ip, port)) = place else {
        return Ok(Ok(0));
    };
    let mut raw = [0; ADDRESS_BYTES];
    raw[..2].copy_from_slice(&AF_INET.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    let written = match room.min(ADDRESS_BYTES) {
        0 => Ok(()),
        room => calls.write(va, &raw[..room])?,
    };
    Ok(written.map(|()| ADDRESS_BYTES as u32))
}

/// Ports to choose from for one socket: each other socket can have one of them.
fn some_ports<D: Datagrams>(calls: &mut D) -> impl FnMut() -> u16 + use<D> {
    let ports: [u16; DATAGRAM_SOCKETS + 1] = core::array::from_fn(|_| calls.any_port());
    let mut ports = ports.into_iter();
    move || ports.next().unwrap_or(0)
}

/// The names of the socket `number`, which gets a port if it has none.
fn with_port<D: Datagrams>(calls: &mut D, number: u64) -> Result<(Place, Option<Place>), i64> {
    let names = |calls: &mut D| table(calls).names(number).map_err(|_| -EBADF);
    let ((_, 0), _) = names(calls)? else {
        return names(calls);
    };
    let ports = some_ports(calls);
    let given = table(calls).have_port(number, ports);
    given.map_err(|_| -EAGAIN)?;
    names(calls)
}

fn bind<D: Datagrams>(
    calls: &mut D,
    number: u64,
    address: (u64, u64),
) -> Result<Result<i64, i64>, D::Stop> {
    let named = match read_address(calls, address)? {
        Ok(named) if named.len >= ADDRESS_BYTES => named,
        Ok(_) => return Ok(Err(-EINVAL)),
        Err(errno) => return Ok(Err(errno)),
    };
    let at = named.place();
    if named.family() != AF_INET && (named.family() != AF_UNSPEC || at.0 != EVERY_ADDRESS) {
        return Ok(Err(-EAFNOSUPPORT));
    }
    if at.0 != EVERY_ADDRESS && !is_loopback(at.0) && Some(at.0) != calls.card() {
        return Ok(Err(-EADDRNOTAVAIL));
    }
    let ports = some_ports(calls);
    Ok(match table(calls).bind(number, at, ports) {
        Ok(()) => Ok(0),
        Err(DatagramError::Bound) => Err(-EINVAL),
        Err(DatagramError::PortTaken) => Err(-EADDRINUSE),
        Err(DatagramError::NoSocket | DatagramError::TooMany) => Err(-EBADF),
    })
}

fn connect<D: Datagrams>(
    calls: &mut D,
    number: u64,
    address: (u64, u64),
) -> Result<Result<i64, i64>, D::Stop> {
    let named = match read_address(calls, address)? {
        Ok(named) if named.len >= 2 => named,
        Ok(_) => return Ok(Err(-EINVAL)),
        Err(errno) => return Ok(Err(errno)),
    };
    if named.family() == AF_UNSPEC {
        let done = table(calls).disconnect(number);
        return Ok(done.map(|()| 0).map_err(|_| -EBADF));
    }
    // It has one from here on, whatever becomes of the call.
    let ((own, port), _) = match with_port(calls, number) {
        Ok(names) => names,
        Err(errno) => return Ok(Err(errno)),
    };
    if named.len < ADDRESS_BYTES {
        return Ok(Err(-EINVAL));
    }
    if named.family() != AF_INET {
        return Ok(Err(-EAFNOSUPPORT));
    }
    // Linux connects to port 0 too. The socket has no peer then, and still
    // sends there.
    if named.place().1 == 0 {
        return Ok(Err(-EINVAL));
    }
    let way = match Way::from(own, named.place(), calls.card()) {
        Ok(way) => way,
        Err(errno) => return Ok(Err(errno)),
    };
    let done = table(calls).connect(number, way.to, way.source, || port);
    Ok(done.map(|()| 0).map_err(|_| -EBADF))
}

fn shut_down(table: &mut DatagramTable, number: u64, how: i32) -> i64 {
    let (receive, send) = match how {
        0 => (true, false),
        1 => (false, true),
        2 => (true, true),
        _ => return -EINVAL,
    };
    // Without a peer the call fails, and has still done it.
    match (
        table.end(number, Ended { receive, send }),
        table.names(number),
    ) {
        (Ok(()), Ok((_, Some(_)))) => 0,
        (Ok(()), Ok((_, None))) => -ENOTCONN,
        _ => -EBADF,
    }
}

/// Which way a datagram goes.
struct Way {
    source: [u8; 4],
    to: Place,
    /// Whether it stays in this machine.
    here: bool,
}

impl Way {
    /// From a socket on `own` of a machine whose card has the address `card`.
    fn from(own: [u8; 4], (ip, port): Place, card: Option<[u8; 4]>) -> Result<Self, i64> {
        // Address 0.0.0.0 is this machine, seen from the socket.
        let ip = match (ip, own) {
            (EVERY_ADDRESS, EVERY_ADDRESS) => LOOPBACK,
            (EVERY_ADDRESS, own) => own,
            (ip, _) => ip,
        };
        let here = is_loopback(ip) || Some(ip) == card;
        let source = match own {
            EVERY_ADDRESS if is_loopback(ip) => LOOPBACK,
            EVERY_ADDRESS => card.ok_or(-ENETUNREACH)?,
            own => own,
        };
        if !here {
            if card.is_none() {
                return Err(-ENETUNREACH);
            }
            if is_loopback(source) {
                return Err(-EINVAL);
            }
            if ip == [255; 4] {
                return Err(-EACCES);
            }
            // The card's driver asks for the one machine that has an address.
            // Groups of machines have none.
            if ip[0] >= 224 {
                return Err(-ENETUNREACH);
            }
        }
        Ok(Self {
            source,
            to: (ip, port),
            here,
        })
    }
}

/// Send the bytes of `parts` as one datagram, to `to` or else to the peer.
fn send<D: Datagrams>(
    calls: &mut D,
    number: u64,
    to: Option<Named>,
    parts: &[Part],
    flags: u64,
) -> Result<Result<i64, i64>, D::Stop> {
    // It has one from here on, whatever becomes of the call.
    let ((own, from), peer) = match with_port(calls, number) {
        Ok(names) => names,
        Err(errno) => return Ok(Err(errno)),
    };
    if flags & MSG_OOB != 0 {
        return Ok(Err(-EOPNOTSUPP));
    }
    let to = match &to {
        Some(named) if named.len < ADDRESS_BYTES => return Ok(Err(-EINVAL)),
        Some(named) if ![AF_INET, AF_UNSPEC].contains(&named.family()) => {
            return Ok(Err(-EAFNOSUPPORT));
        }
        Some(named) if named.place().1 == 0 => return Ok(Err(-EINVAL)),
        Some(named) => Some(named.place()),
        None => None,
    };
    let Some(to) = to.or(peer) else {
        return Ok(Err(-EDESTADDRREQ));
    };
    let way = match Way::from(own, to, calls.card()) {
        Ok(way) => way,
        Err(errno) => return Ok(Err(errno)),
    };
    let len = parts
        .iter()
        .fold(0u64, |sum, part| sum.saturating_add(part.1));
    if len > LARGEST {
        return Ok(Err(-EMSGSIZE));
    }
    // A card that fails says so when it has to send.
    calls.hear()?.ok();
    if table(calls).take_refusal(number) == Ok(true) {
        return Ok(Err(-ECONNREFUSED));
    }
    if table(calls).ended(number).is_ok_and(|ended| ended.send) {
        return Ok(Err(-EPIPE));
    }
    if flags & MSG_MORE != 0 {
        return calls.refuse(Gap::Cork).map(Err);
    }
    // Nothing here cuts a datagram in pieces for the wire, and one that is
    // larger than all that may wait could never arrive.
    let most = if way.here {
        DATAGRAM_BYTES_WAITING
    } else {
        DATAGRAM_ON_WIRE
    };
    if len > most as u64 {
        return Ok(Err(-EMSGSIZE));
    }
    let data = match gather(calls, parts, len as usize)? {
        Ok(data) => data,
        Err(errno) => return Ok(Err(errno)),
    };
    let data = data.as_slice();
    if way.here {
        let (table, budget) = calls.state();
        let passed = table.pass(number, way.source, way.to, data, budget);
        return Ok(passed.map(|_| len as i64).map_err(|_| -EBADF));
    }
    let sent = calls.send(from, way.to, data)?;
    Ok(sent.map(|()| len as i64))
}

/// The `len` bytes of `parts`, in the kernel's own memory.
fn gather<D: Datagrams>(
    calls: &mut D,
    parts: &[Part],
    len: usize,
) -> Result<Result<Vec<u8>, i64>, D::Stop> {
    let mut data = Vec::new();
    if budget(calls).charge().is_err() || data.try_reserve_exact(len).is_err() {
        return Ok(Err(-ENOMEM));
    }
    data.resize(len, 0);
    let mut rest = data.as_mut_slice();
    for &(va, len) in parts.iter().filter(|part| part.1 > 0) {
        let (piece, after) = rest.split_at_mut((len as usize).min(rest.len()));
        rest = after;
        if let Err(errno) = calls.read(va, piece)? {
            return Ok(Err(errno));
        }
    }
    Ok(Ok(data))
}

/// What a call has received.
struct Got {
    /// The bytes that the program has now, and those that the datagram had.
    copied: i64,
    whole: i64,
    /// Nobody, if the socket receives nothing any more.
    from: Option<Place>,
}

impl Got {
    /// What a call with `flags` returns.
    fn counted(&self, flags: u64) -> i64 {
        if flags & MSG_TRUNC != 0 {
            self.whole
        } else {
            self.copied
        }
    }
}

/// Take the datagram that has waited longest and spread it over `parts`. What
/// does not fit is lost, and so is all of it if the program's memory is not
/// there.
fn receive<D: Datagrams>(
    calls: &mut D,
    number: u64,
    parts: &[Part],
    flags: u64,
) -> Result<Result<Got, i64>, D::Stop> {
    // Nothing ever comes into the queue that this asks for.
    if flags & MSG_ERRQUEUE != 0 {
        return Ok(Err(-EAGAIN));
    }
    let heard = calls.hear()?;
    if table(calls).take_refusal(number) == Ok(true) {
        return Ok(Err(-ECONNREFUSED));
    }
    let from = match table(calls).first(number) {
        Ok(Some(datagram)) => datagram.ip,
        Ok(None) => {
            let ended = table(calls).ended(number).is_ok_and(|ended| ended.receive);
            // One that would not wait hears that nothing is there yet.
            if ended && calls.waits() {
                let (copied, whole, from) = (0, 0, None);
                return Ok(Ok(Got {
                    copied,
                    whole,
                    from,
                }));
            }
            // What a broken card should bring never comes.
            let hears = table(calls).hears(number) == Ok(true);
            return Ok(Err(heard.err().filter(|_| hears).unwrap_or(-EAGAIN)));
        }
        Err(_) => return Ok(Err(-EBADF)),
    };
    if let Err(errno) = calls.before_read(from)? {
        return Ok(Err(errno));
    }
    let Ok(Some(datagram)) = table(calls).take(number) else {
        return Ok(Err(-EBADF));
    };
    let spread = spread(calls, parts, &datagram)?;
    if flags & MSG_PEEK != 0 && table(calls).put_back(number, datagram).is_err() {
        return Ok(Err(-EBADF));
    }
    Ok(spread)
}

fn spread<D: Datagrams>(
    calls: &mut D,
    parts: &[Part],
    datagram: &Datagram,
) -> Result<Result<Got, i64>, D::Stop> {
    let mut rest = datagram.payload.as_slice();
    for &(va, len) in parts {
        let fits = usize::try_from(len).unwrap_or(usize::MAX).min(rest.len());
        let (piece, after) = rest.split_at(fits);
        if !piece.is_empty()
            && let Err(errno) = calls.write(va, piece)?
        {
            return Ok(Err(errno));
        }
        rest = after;
    }
    let whole = datagram.payload.len();
    Ok(Ok(Got {
        copied: (whole - rest.len()) as i64,
        whole: whole as i64,
        from: Some((datagram.ip, datagram.port)),
    }))
}

fn receive_from<D: Datagrams>(
    calls: &mut D,
    number: u64,
    [_, va, len, flags, from_va, len_va]: [u64; 6],
) -> Result<Result<i64, i64>, D::Stop> {
    let got = match receive(calls, number, &[(va, len)], flags)? {
        Ok(got) => got,
        Err(errno) => return Ok(Err(errno)),
    };
    if from_va != 0
        && let Err(errno) = write_address(calls, (from_va, len_va), got.from)?
    {
        return Ok(Err(errno));
    }
    Ok(Ok(got.counted(flags)))
}

/// What a program says about a message (`struct msghdr`).
struct Header {
    name_va: u64,
    name_len: i32,
    list_va: u64,
    count: u64,
    control_va: u64,
    control_len: u64,
}

fn read_header<D: Datagrams>(calls: &mut D, va: u64) -> Result<Result<Header, i64>, D::Stop> {
    let mut raw = [0; MSGHDR_BYTES];
    if let Err(errno) = calls.read(va, &mut raw)? {
        return Ok(Err(errno));
    }
    let word = |at: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&raw[at..at + 8]);
        u64::from_le_bytes(word)
    };
    let name_va = word(MSGHDR_NAME);
    let name_len = word(MSGHDR_NAMELEN) as i32;
    if name_va != 0 && name_len < 0 {
        return Ok(Err(-EINVAL));
    }
    Ok(Ok(Header {
        name_va,
        name_len,
        list_va: word(MSGHDR_IOV),
        count: word(MSGHDR_IOVLEN),
        control_va: word(MSGHDR_CONTROL),
        control_len: word(MSGHDR_CONTROLLEN),
    }))
}

fn parts_of_message<D: Datagrams>(
    calls: &mut D,
    header: &Header,
) -> Result<Result<FallibleVec<Part>, i64>, D::Stop> {
    if header.count > MAX_PARTS as u64 {
        return Ok(Err(-EMSGSIZE));
    }
    let parts = parts_of(calls, budget::<D>, header.list_va, header.count)?;
    Ok(parts.map(|(parts, _)| parts))
}

fn send_message<D: Datagrams>(
    calls: &mut D,
    number: u64,
    va: u64,
    flags: u64,
) -> Result<Result<i64, i64>, D::Stop> {
    let header = match read_header(calls, va)? {
        Ok(header) => header,
        Err(errno) => return Ok(Err(errno)),
    };
    let to = if header.name_va == 0 || header.name_len == 0 {
        None
    } else {
        // Here, unlike for `sendto`, one that is too long is cut.
        let len = (header.name_len as u64).min(LONGEST_ADDRESS as u64);
        match read_address(calls, (header.name_va, len))? {
            Ok(named) => Some(named),
            Err(errno) => return Ok(Err(errno)),
        }
    };
    let parts = match parts_of_message(calls, &header)? {
        Ok(parts) => parts,
        Err(errno) => return Ok(Err(errno)),
    };
    // Nothing that goes with a datagram is carried out here, and none of it is
    // left out in silence.
    if header.control_len > 0 {
        if let Err(errno) = calls.read(header.control_va, &mut [0; 1])? {
            return Ok(Err(errno));
        }
        return calls.refuse(Gap::Control).map(Err);
    }
    send(calls, number, to, parts.as_slice(), flags)
}

fn receive_message<D: Datagrams>(
    calls: &mut D,
    number: u64,
    va: u64,
    flags: u64,
) -> Result<Result<i64, i64>, D::Stop> {
    let header = match read_header(calls, va)? {
        Ok(header) => header,
        Err(errno) => return Ok(Err(errno)),
    };
    let parts = match parts_of_message(calls, &header)? {
        Ok(parts) => parts,
        Err(errno) => return Ok(Err(errno)),
    };
    let got = match receive(calls, number, parts.as_slice(), flags)? {
        Ok(got) => got,
        Err(errno) => return Ok(Err(errno)),
    };
    let field = |at: usize| va.checked_add(at as u64).ok_or(-EFAULT);
    let (len_va, control_va, flags_va) = match (
        field(MSGHDR_NAMELEN),
        field(MSGHDR_CONTROLLEN),
        field(MSGHDR_FLAGS),
    ) {
        (Ok(len), Ok(control), Ok(flags)) => (len, control, flags),
        _ => return Ok(Err(-EFAULT)),
    };
    if header.name_va != 0 {
        let room = header.name_len as usize;
        let len = match put_address(calls, header.name_va, room, got.from)? {
            Ok(len) => len,
            Err(errno) => return Ok(Err(errno)),
        };
        if let Err(errno) = calls.write(len_va, &len.to_le_bytes())? {
            return Ok(Err(errno));
        }
    }
    let cut = if got.copied < got.whole { MSG_TRUNC } else { 0 };
    let told = (cut | flags & MSG_CMSG_CLOEXEC) as u32;
    for (va, bytes) in [
        (control_va, &0u64.to_le_bytes()[..]),
        (flags_va, &told.to_le_bytes()[..]),
    ] {
        if let Err(errno) = calls.write(va, bytes)? {
            return Ok(Err(errno));
        }
    }
    Ok(Ok(got.counted(flags)))
}

#[cfg(test)]
mod tests {
    //! A program on a running Linux made the calls of `tests/linux_datagrams.txt`,
    //! and what came of each is recorded there. Here the same calls are answered
    //! again, by what the lab and the booted guest share.

    use super::*;
    use crate::elf_loader::TargetIsa;
    use crate::graft_tier0::linux_abi::common::{
        errno::EIO,
        msg::{MSG_DONTWAIT, MSG_NOSIGNAL, MSG_WAITALL},
    };
    use crate::net_proto::{
        ETHERTYPE_IPV4, EthHeader, MAX_ETH_FRAME_BYTES, PROTO_ICMP, PROTO_UDP, encode_eth,
        encode_icmp_error, encode_ipv4, encode_udp_eth_frame,
    };
    use alloc::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        format,
        string::{String, ToString},
        vec,
    };
    use core::convert::Infallible;

    const RECORDED: &str = include_str!("../../tests/linux_datagrams.txt");

    /// Where this answers otherwise on purpose: the sequence, the call and the
    /// answer here. Each row has to be needed.
    const DIFFERENT: &[(&str, &str, &str)] = &[
        // A zone's programs may take any port, as in a container.
        (
            "A port below 1024 for an ordinary user.",
            "bind s 127.0.0.1:53",
            "0",
        ),
        // Nobody can answer from port 0.
        ("Port 0 as the peer.", "connect s 127.0.0.1:0", "EINVAL"),
        ("Port 0 as the peer.", "send s 1", "EDESTADDRREQ"),
        ("The gateway's port 0.", "connect s 10.0.2.2:0", "EINVAL"),
        ("The gateway's port 0.", "own s", "0.0.0.0:s"),
        // Nothing here gathers one datagram from several calls.
        (
            "A datagram in two pieces.",
            "send s 2 127.0.0.1:t MORE",
            "EOPNOTSUPP",
        ),
        // The kernel's heap is small, and the driver sends whole frames.
        (
            "As large as they can be.",
            "send s 65507 127.0.0.1:t",
            "EMSGSIZE",
        ),
        ("Larger than a frame.", "send s 1473 10.0.2.2:9", "EMSGSIZE"),
        // No control data is carried out, and none is passed over in silence.
        (
            "Control data that is shorter than a head.",
            "sendmsg t 3 127.0.0.1:s control=8",
            "EOPNOTSUPP",
        ),
        (
            "Control data with a head of length 0.",
            "sendmsg t 3 127.0.0.1:s control=16",
            "EOPNOTSUPP",
        ),
        // The driver reaches one machine at a time and knows no broadcast
        // address of the network. What is sent there goes to nobody.
        (
            "The network's own addresses.",
            "bind s 10.0.2.255:0",
            "EADDRNOTAVAIL",
        ),
        (
            "The network's own addresses.",
            "bind t 255.255.255.255:0",
            "EADDRNOTAVAIL",
        ),
        (
            "The network's own addresses.",
            "bind u 224.0.0.251:0",
            "EADDRNOTAVAIL",
        ),
        ("To everybody on the network.", "send s 1 10.0.2.255:9", "1"),
        (
            "To everybody on the network.",
            "connect s 10.0.2.255:9",
            "0",
        ),
        ("To a group.", "send s 1 224.0.0.251:9", "ENETUNREACH"),
        (
            "To an address that nobody can have.",
            "send s 1 240.0.0.1:9",
            "ENETUNREACH",
        ),
        // After a connect that failed, Linux loses all but the first of what
        // the socket sends to the peer that it still has, and says nothing.
        (
            "Refused twice after a connect that failed.",
            "events s soon",
            "0xc",
        ),
        (
            "Refused twice after a connect that failed.",
            "recv s 9",
            "ECONNREFUSED",
        ),
        (
            "A connect that fails, and what still arrives.",
            "recv t 10",
            "1 k from 127.0.0.1:s",
        ),
    ];

    const ERRORS: &[(i64, &str)] = &[
        (EACCES, "EACCES"),
        (EADDRINUSE, "EADDRINUSE"),
        (EADDRNOTAVAIL, "EADDRNOTAVAIL"),
        (EAFNOSUPPORT, "EAFNOSUPPORT"),
        (EAGAIN, "EAGAIN"),
        (ECONNREFUSED, "ECONNREFUSED"),
        (EDESTADDRREQ, "EDESTADDRREQ"),
        (EFAULT, "EFAULT"),
        (EINVAL, "EINVAL"),
        (EMSGSIZE, "EMSGSIZE"),
        (ENETUNREACH, "ENETUNREACH"),
        (ENOTCONN, "ENOTCONN"),
        (EOPNOTSUPP, "EOPNOTSUPP"),
        (EPIPE, "EPIPE"),
    ];

    const FLAGS: &[(&str, u64)] = &[
        ("OOB", MSG_OOB),
        ("PEEK", MSG_PEEK),
        ("TRUNC", MSG_TRUNC),
        ("WAITALL", MSG_WAITALL),
        ("DONTWAIT", MSG_DONTWAIT),
        ("NOSIGNAL", MSG_NOSIGNAL),
        ("MORE", MSG_MORE),
        ("ERRQUEUE", MSG_ERRQUEUE),
        ("CLOEXEC", MSG_CMSG_CLOEXEC),
    ];

    // The program's memory, and an address where it has none.
    const BAD: u64 = 0x10;
    const DATA: u64 = 0x1_0000;
    const NAME: u64 = DATA + 0x2_0000;
    const NAME_BYTES: usize = 0x100;
    const LEN: u64 = NAME + 0x100;
    const HEADER: u64 = LEN + 0x100;
    const PARTS: u64 = HEADER + 0x100;
    const CONTROL: u64 = PARTS + 0x5000;
    const END: u64 = CONTROL + 0x100;

    const CARD: ([u8; 6], [u8; 4]) = ([0x52, 0x54, 0, 0x12, 0x34, 0x56], [10, 0, 2, 15]);
    const GATEWAY: ([u8; 6], [u8; 4]) = ([0x52, 0x55, 10, 0, 2, 2], [10, 0, 2, 2]);
    const STRANGER: ([u8; 6], [u8; 4]) = ([0x52, 0x55, 10, 0, 2, 66], [10, 0, 2, 66]);

    struct Machine {
        table: DatagramTable,
        budget: AllocBudget,
        memory: Vec<u8>,
        /// The sockets that are open, and whether each of them waits.
        sockets: BTreeMap<char, (u64, bool)>,
        /// The last port of each, which outlives it.
        ports: BTreeMap<char, u16>,
        sends: usize,
        chosen: u16,
        waits: bool,
        /// What comes from the network and has not been heard.
        air: VecDeque<Vec<u8>>,
        /// The card fails.
        broken: bool,
        /// The program may see nothing.
        unseen: bool,
        /// Where the datagrams came from that it was to see.
        shown: Vec<[u8; 4]>,
        refused: Vec<&'static str>,
    }

    impl Program for Machine {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            TargetIsa::Aarch64
        }

        fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(place_in(va, into.len()).map(|at| into.copy_from_slice(&self.memory[at])))
        }

        fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(place_in(va, from.len()).map(|at| self.memory[at].copy_from_slice(from)))
        }
    }

    fn place_in(va: u64, len: usize) -> Result<core::ops::Range<usize>, i64> {
        let end = va.checked_add(len as u64).ok_or(-EFAULT)?;
        if va < DATA || end > END {
            return Err(-EFAULT);
        }
        Ok((va - DATA) as usize..(end - DATA) as usize)
    }

    impl Datagrams for Machine {
        fn state(&mut self) -> (&mut DatagramTable, &mut AllocBudget) {
            (&mut self.table, &mut self.budget)
        }

        fn card(&self) -> Option<[u8; 4]> {
            Some(CARD.1)
        }

        fn any_port(&mut self) -> u16 {
            self.chosen += 1;
            self.chosen
        }

        /// The gateway's port 7 sends back what comes, after a stranger has sent
        /// something. Nobody listens on its other ports, and no other machine is
        /// there.
        fn send(
            &mut self,
            from: u16,
            (ip, port): Place,
            data: &[u8],
        ) -> Result<Result<(), i64>, Infallible> {
            if ip != GATEWAY.1 {
                return Ok(Ok(()));
            }
            let mut frame = [0; MAX_ETH_FRAME_BYTES];
            if port == 7 {
                for ((mac, ip), said) in [(STRANGER, &b"stranger"[..]), (GATEWAY, data)] {
                    let budget = &mut self.budget;
                    let len = encode_udp_eth_frame(
                        mac, CARD.0, ip, CARD.1, 1, port, from, said, &mut frame, budget,
                    );
                    self.air.push_back(frame[..len.unwrap()].to_vec());
                }
                return Ok(Ok(()));
            }
            let (mut error, mut packet) = ([0; 64], [0; 128]);
            let len = encode_icmp_error(3, 3, PROTO_UDP, CARD.1, ip, from, port, &mut error);
            let error = &error[..len.unwrap()];
            let len = encode_ipv4(ip, CARD.1, PROTO_ICMP, 1, 0, false, error, &mut packet);
            let head = EthHeader {
                dst: CARD.0,
                src: GATEWAY.0,
                ethertype: ETHERTYPE_IPV4,
            };
            let len = encode_eth(head, &packet[..len.unwrap()], &mut frame);
            self.air.push_back(frame[..len.unwrap()].to_vec());
            Ok(Ok(()))
        }

        fn hear(&mut self) -> Result<Result<(), i64>, Infallible> {
            if self.broken {
                return Ok(Err(-EIO));
            }
            while let Some(frame) = self.air.pop_front() {
                self.table.deliver(CARD.0, CARD.1, &frame, &mut self.budget);
            }
            Ok(Ok(()))
        }

        fn before_read(&mut self, from: [u8; 4]) -> Result<Result<(), i64>, Infallible> {
            if self.unseen {
                return Ok(Err(-EACCES));
            }
            self.shown.push(from);
            Ok(Ok(()))
        }

        fn waits(&self) -> bool {
            self.waits
        }

        fn refuse(&mut self, what: Gap) -> Result<i64, Infallible> {
            self.refused.push(what.reason());
            Ok(-EOPNOTSUPP)
        }
    }

    /// The words of a line after its call and its socket.
    #[derive(Clone, Copy)]
    struct Words<'a>(&'a [&'a str]);

    impl<'a> Words<'a> {
        fn option(self, name: &str) -> Option<&'a str> {
            let named = |word: &&'a str| word.strip_prefix(name)?.strip_prefix('=');
            self.0.iter().find_map(named)
        }

        fn number(self, name: &str) -> Option<i64> {
            self.option(name).map(|text| text.parse().unwrap())
        }

        /// The pointer itself, or what the option says in its place.
        fn pointer(self, name: &str, itself: u64) -> u64 {
            match self.option(name) {
                None => itself,
                Some("bad") => BAD,
                Some(_) => 0,
            }
        }

        fn flags(self) -> u64 {
            let named = FLAGS.iter().filter(|flag| self.0.contains(&flag.0));
            named.fold(0, |all, flag| all | flag.1)
        }

        fn room(self) -> i64 {
            self.number("room").unwrap_or(16)
        }

        /// Whether the call is given space for an address.
        fn has_name(self) -> bool {
            self.option("from").is_none()
        }
    }

    impl Machine {
        fn new() -> Self {
            Self {
                table: DatagramTable::new(),
                budget: AllocBudget::unlimited(),
                memory: vec![0; (END - DATA) as usize],
                sockets: BTreeMap::new(),
                ports: BTreeMap::new(),
                sends: 0,
                chosen: 40_000,
                waits: false,
                air: VecDeque::new(),
                broken: false,
                unseen: false,
                shown: Vec::new(),
                refused: Vec::new(),
            }
        }

        fn at(&mut self, va: u64, len: usize) -> &mut [u8] {
            let at = place_in(va, len).unwrap();
            &mut self.memory[at]
        }

        fn put(&mut self, va: u64, bytes: &[u8]) {
            self.at(va, bytes.len()).copy_from_slice(bytes);
        }

        fn word(&mut self, va: u64) -> i32 {
            i32::from_le_bytes(self.at(va, 4).try_into().unwrap())
        }

        /// The address that a line names, and its length.
        fn address(&mut self, words: Words<'_>) -> (u64, i64) {
            let is_place = |word: &&&str| word.contains(':') || ["bad", "none"].contains(*word);
            let text = words.0.iter().rfind(is_place).copied().unwrap_or("none");
            let len = words
                .number("len")
                .unwrap_or(if text == "none" { 0 } else { 16 });
            let (ip, port) = match text {
                "none" => return (0, len),
                "bad" => return (BAD, len),
                place => place.split_once(':').unwrap(),
            };
            let port = port.parse().unwrap_or_else(|_| {
                let known = self.ports.get(&port.chars().next().unwrap());
                known.copied().unwrap_or(5009)
            });
            let family = words.number("family").unwrap_or(AF_INET.into()) as u16;
            let mut raw = [0; NAME_BYTES];
            raw[..2].copy_from_slice(&family.to_le_bytes());
            raw[2..4].copy_from_slice(&u16::to_be_bytes(port));
            for (byte, text) in raw[4..8].iter_mut().zip(ip.split('.')) {
                *byte = text.parse().unwrap();
            }
            self.put(NAME, &raw);
            (NAME, len)
        }

        /// Letters to send, in the order of the alphabet. Each send of a sequence
        /// starts elsewhere.
        fn fill(&mut self, len: usize) {
            let first = self.sends * 5;
            self.sends += 1;
            for (at, byte) in self.at(DATA, len).iter_mut().enumerate() {
                *byte = b'a' + ((first + at) % 26) as u8;
            }
        }

        /// The parts that a line names, one behind the other: with a gap after
        /// each if they are `apart`, and full of letters to send if not.
        fn parts(&mut self, text: &str, apart: u64) -> Vec<Part> {
            let (mut parts, mut at) = (Vec::new(), DATA);
            for part in text.split('+').filter(|_| text != "none") {
                let (part, times) = part.split_once('*').unwrap_or((part, "1"));
                let (va, len) = match part.strip_prefix("bad") {
                    Some(len) => (Some(BAD), len),
                    None => (None, part),
                };
                let len: i64 = len.parse().unwrap();
                for _ in 0..times.parse().unwrap() {
                    parts.push((va.unwrap_or(at), len as u64));
                    if len > 0 {
                        at += len as u64 + apart;
                    }
                }
            }
            if apart == 0 {
                self.fill((at - DATA) as usize);
            }
            for (number, (va, len)) in parts.iter().enumerate() {
                let at = PARTS + 16 * number as u64;
                self.put(at, &va.to_le_bytes());
                self.put(at + 8, &len.to_le_bytes());
            }
            parts
        }

        fn header(&mut self, words: Words<'_>, count: usize, (va, len): (u64, i64)) -> u64 {
            let control = words.number("control");
            let control_va = control.map_or(0, |_| CONTROL);
            let mut raw = [0xFF; MSGHDR_BYTES];
            let mut word = |at: usize, word: u64| {
                raw[at..at + 8].copy_from_slice(&word.to_le_bytes());
            };
            word(MSGHDR_NAME, va);
            word(MSGHDR_NAMELEN, u64::from(len as u32));
            word(MSGHDR_IOV, words.pointer("list", PARTS));
            word(MSGHDR_IOVLEN, count as u64);
            word(MSGHDR_CONTROL, words.pointer("controlat", control_va));
            word(MSGHDR_CONTROLLEN, control.unwrap_or(0) as u64);
            self.put(HEADER, &raw);
            self.put(CONTROL, &[0; 0x100]);
            words.pointer("message", HEADER)
        }

        /// What `readv` and `writev` do with a list before it comes to a socket.
        fn list(&mut self, parts: &[Part]) -> Result<Vec<Part>, i64> {
            if parts.len() > MAX_PARTS {
                return Err(-EINVAL);
            }
            let read = parts_of(self, budget::<Self>, PARTS, parts.len() as u64);
            read.unwrap().map(|read| read.0.as_slice().to_vec())
        }

        /// The address that the program was told, for which it had this room.
        fn told_place(&mut self, room: i64) -> String {
            let raw: [u8; NAME_BYTES] = self.at(NAME, NAME_BYTES).try_into().unwrap();
            let len = room.clamp(0, 16) as usize;
            let place = ([raw[4], raw[5], raw[6], raw[7]], [raw[2], raw[3]]);
            let port = u16::from_be_bytes(place.1);
            let mut owners = self.ports.iter().filter(|known| *known.1 == port);
            let port = match owners.next() {
                _ if port <= 40_000 => format!(":{port}"),
                Some((name, _)) => format!(":{name}"),
                None => ":?".into(),
            };
            let [a, b, c, d] = place.0;
            let mut told = match len {
                4.. if raw[..len] == [0xEE; 16][..len] => "nobody".into(),
                0..4 => "nothing".into(),
                4..8 => port,
                _ => format!("{a}.{b}.{c}.{d}{port}"),
            };
            if len >= 4 && told != "nobody" {
                assert_eq!(raw[..2], AF_INET.to_le_bytes());
            }
            if told != "nobody" && raw[8.min(len)..len].iter().any(|byte| *byte != 0) {
                told += " and not zero";
            }
            if raw[len..].iter().any(|byte| *byte != 0xEE) {
                told += " and more";
            }
            told
        }

        /// The bytes that arrived in `parts`, as a line shows them, for a call
        /// that returned `got`. Nothing else may have changed.
        fn told_bytes(&mut self, parts: &[Part], got: i64) -> String {
            let mut bytes = Vec::new();
            for &(va, len) in parts.iter().filter(|part| part.0 != BAD && part.1 > 0) {
                let rest = (got as usize).saturating_sub(bytes.len());
                let (come, after) = self
                    .at(va, len as usize + 1)
                    .split_at(rest.min(len as usize));
                bytes.extend_from_slice(come);
                assert!(after.iter().all(|byte| *byte == b'.'), "more than that");
            }
            let next = |byte: u8| if byte == b'z' { b'a' } else { byte + 1 };
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            match bytes.as_slice() {
                [] => " -".into(),
                all if all.windows(2).all(|two| two[1] == next(two[0])) => {
                    let more = if all.len() > 4 { ".." } else { "" };
                    format!(" {}{more}", text(&all[..all.len().min(4)]))
                }
                all => format!(" \"{}\"", text(&all[..all.len().min(16)])),
            }
        }

        fn call(&mut self, number: u64, call: Syscall, args: [u64; 5]) -> i64 {
            let [a, b, c, d, e] = args;
            let Ok(told) = answer(self, number, call, [u64::MAX, a, b, c, d, e]);
            told.unwrap()
        }

        /// What came of a line up to its ` = `, as it is recorded.
        fn step(&mut self, line: &str) -> String {
            let all: Vec<&str> = line.split(' ').collect();
            let (call, name) = (all[0], all[1].chars().next().unwrap());
            let words = Words(&all[2..]);
            let is_known = |word: &&str| {
                word.contains(['=', ':', '+', '*'])
                    || word.trim_start_matches("bad").parse::<i64>().is_ok()
                    || ["none", "bad", "waits", "soon"].contains(word)
                    || FLAGS.iter().any(|flag| flag.0 == *word)
            };
            assert!(words.0.iter().all(is_known), "{line}");
            let told = self.ask(call, name, words);
            if let Some((number, _)) = self.sockets.get(&name)
                && let Ok(((_, port), _)) = self.table.names(*number)
                && port != 0
            {
                self.ports.insert(name, port);
            }
            told
        }

        fn ask(&mut self, call: &str, name: char, words: Words<'_>) -> String {
            if call == "udp" {
                let number = self.table.open().unwrap();
                let open = (number, words.0.contains(&"waits"));
                assert_eq!(self.sockets.insert(name, open), None);
                return "0".into();
            }
            let (number, waits) = self.sockets[&name];
            let (flags, room) = (words.flags(), words.room());
            self.waits = waits && flags & MSG_DONTWAIT == 0;
            let first = words.0.first().copied().unwrap_or_default();
            if ["recv", "read", "readv", "recvmsg", "own", "peer"].contains(&call) {
                self.put(NAME, &[0xEE; NAME_BYTES]);
                self.put(LEN, &(room as i32).to_le_bytes());
            }
            let from = (words.pointer("from", NAME), words.pointer("size", LEN));
            let got = match call {
                "close" => {
                    self.sockets.remove(&name);
                    self.table.close(number).map_or(-EBADF, |()| 0)
                }
                "bind" | "connect" => {
                    let (va, len) = self.address(words);
                    let call = if call == "bind" {
                        Syscall::Bind
                    } else {
                        Syscall::Connect
                    };
                    self.call(number, call, [va, len as u64, 0, 0, 0])
                }
                "own" | "peer" => {
                    let call = if call == "own" {
                        Syscall::Getsockname
                    } else {
                        Syscall::Getpeername
                    };
                    let got = self.call(number, call, [from.0, from.1, 0, 0, 0]);
                    if got == 0 {
                        let size = match words.option("room") {
                            Some(_) => format!(" size {}", self.word(LEN)),
                            None => String::new(),
                        };
                        return self.told_place(room) + &size;
                    }
                    got
                }
                "shutdown" => {
                    let how: i64 = first.parse().unwrap();
                    self.call(number, Syscall::Shutdown, [how as u64, 0, 0, 0, 0])
                }
                "send" | "write" => {
                    let len = first.parse().unwrap();
                    self.fill(len);
                    let data = words.pointer("data", DATA);
                    if call == "write" {
                        let Ok(got) = write(self, number, &[(data, len as u64)]);
                        got
                    } else {
                        let to = self.address(words);
                        let args = [data, len as u64, flags, to.0, to.1 as u64];
                        self.call(number, Syscall::Sendto, args)
                    }
                }
                "writev" => {
                    let parts = self.parts(first, 0);
                    match self.list(&parts) {
                        Ok(parts) if parts.iter().all(|part| part.1 == 0) => 0,
                        Ok(parts) => {
                            let Ok(got) = write(self, number, &parts);
                            got
                        }
                        Err(errno) => errno,
                    }
                }
                "sendmsg" => {
                    let parts = self.parts(first, 0).len();
                    let to = self.address(words);
                    let header = self.header(words, parts, to);
                    self.call(number, Syscall::Sendmsg, [header, flags, 0, 0, 0])
                }
                "recv" | "read" => return self.receives(call, number, words, from),
                "readv" | "recvmsg" => return self.receives_parts(call, number, words, from.0),
                "events" => {
                    let Ok(_) = self.hear();
                    return format!("{:#x}", events(&self.table, number).unwrap());
                }
                "waiting" => {
                    let first = self.table.first(number).unwrap();
                    first.map_or(0, |datagram| datagram.payload.len() as i64)
                }
                "error" if self.table.take_refusal(number).unwrap() => -ECONNREFUSED,
                "error" => 0,
                other => panic!("{other}"),
            };
            told(got)
        }

        fn receives(
            &mut self,
            call: &str,
            number: u64,
            words: Words<'_>,
            from: (u64, u64),
        ) -> String {
            let len: usize = words.0[0].parse().unwrap();
            self.at(DATA, len + 1).fill(b'.');
            let part = (words.pointer("data", DATA), len as u64);
            if call == "read" {
                let Ok(got) = read(self, number, &[part]);
                return match got {
                    0.. => format!("{got}{}", self.told_bytes(&[part], got)),
                    _ => told(got),
                };
            }
            let args = [part.0, part.1, words.flags(), from.0, from.1];
            let got = self.call(number, Syscall::Recvfrom, args);
            if got < 0 {
                return told(got);
            }
            let mut line = format!("{got}{}", self.told_bytes(&[part], got));
            if words.has_name() {
                line += &format!(" from {}", self.told_place(words.room()));
            }
            if words.option("room").is_some() {
                line += &format!(" size {}", self.word(LEN));
            }
            line
        }

        fn receives_parts(
            &mut self,
            call: &str,
            number: u64,
            words: Words<'_>,
            from_va: u64,
        ) -> String {
            self.at(DATA, 0x1000).fill(b'.');
            let parts = self.parts(words.0[0], 1);
            if call == "readv" {
                let got = match self.list(&parts) {
                    Ok(parts) => {
                        let Ok(got) = read(self, number, &parts);
                        got
                    }
                    Err(errno) => errno,
                };
                return match got {
                    0.. => format!("{got}{}", self.told_bytes(&parts, got)),
                    _ => told(got),
                };
            }
            let header = self.header(words, parts.len(), (from_va, words.room()));
            let got = self.call(number, Syscall::Recvmsg, [header, words.flags(), 0, 0, 0]);
            if got < 0 {
                return told(got);
            }
            let mut line = format!("{got}{}", self.told_bytes(&parts, got));
            if words.has_name() {
                line += &format!(" from {}", self.told_place(words.room()));
            }
            let name = self.word(HEADER + MSGHDR_NAMELEN as u64);
            let control = self.at(HEADER + MSGHDR_CONTROLLEN as u64, 8);
            let control = u64::from_le_bytes((&*control).try_into().unwrap());
            let flags = match self.word(HEADER + MSGHDR_FLAGS as u64) {
                0 => "0".into(),
                flags => format!("{flags:#x}"),
            };
            line + &format!(" name {name} control {control} flags {flags}")
        }
    }

    fn told(got: i64) -> String {
        let named = ERRORS.iter().find(|error| error.0 == -got);
        named.map_or_else(|| got.to_string(), |error| error.1.into())
    }

    /// Every call of `recorded` whose answer is another one here, with it. The
    /// rows of [`DIFFERENT`] that were needed go into `needed`.
    fn differences(recorded: &str, needed: &mut BTreeSet<usize>) -> (usize, Vec<String>) {
        let (mut calls, mut found) = (0, Vec::new());
        for sequence in recorded.split("\n\n") {
            let mut machine = Machine::new();
            let mut lines = sequence.lines();
            let title = lines.find(|line| line.starts_with("# ")).unwrap_or("# ");
            for (number, line) in lines.enumerate() {
                let (call, linux) = line.rsplit_once(" = ").unwrap();
                let here = machine.step(call);
                calls += 1;
                let known = (DIFFERENT.iter())
                    .position(|row| (row.0, row.1) == (&title[2..], call) && row.2 != linux);
                needed.extend(known);
                if here != known.map_or(linux, |row| DIFFERENT[row].2) {
                    found.push(format!("{title} Call {number}:\n{line}\nhere: {here}"));
                    break;
                }
            }
        }
        (calls, found)
    }

    #[test]
    fn fos_no9pa_datagram_calls_answer_as_linux_does() {
        let (_, sequences) = RECORDED.split_once("\n\n").unwrap();
        let mut needed = BTreeSet::new();
        let (calls, found) = differences(sequences, &mut needed);
        assert!(found.is_empty(), "{}: {}", found.len(), found.join("\n\n"));
        assert!(calls > 1000, "only {calls} calls");
        let rows: Vec<_> = (0..DIFFERENT.len()).collect();
        assert_eq!(needed.into_iter().collect::<Vec<_>>(), rows);
    }

    #[test]
    fn fos_no9pa_what_is_not_carried_out_is_written_down() {
        let mut machine = Machine::new();
        for line in ["udp t", "bind t 127.0.0.1:0", "udp s"] {
            assert_eq!(machine.step(line), "0");
        }
        assert!(machine.refused.is_empty());
        for line in [
            "send s 2 127.0.0.1:t MORE",
            "sendmsg s 3 127.0.0.1:t control=16",
        ] {
            assert_eq!(machine.step(line), "EOPNOTSUPP");
        }
        assert_eq!(machine.refused, ["datagram:more", "sendmsg:control"]);
        assert_eq!(machine.step("recv t 64"), "EAGAIN");
    }

    /// Only a socket that the card should bring something is told that it fails.
    /// What has come already, and what the program may not see yet, waits.
    #[test]
    fn fos_no9pa_a_failure_loses_no_datagram() {
        let mut machine = Machine::new();
        for (line, want) in [
            ("udp s", "0"),
            ("bind s 127.0.0.1:0", "0"),
            ("udp u", "0"),
            ("bind u 10.0.2.15:0", "0"),
            ("send u 3 10.0.2.2:7", "3"),
        ] {
            assert_eq!(machine.step(line), want);
        }
        machine.broken = true;
        assert_eq!(machine.step("recv s 64"), "EAGAIN");
        assert_eq!(machine.step("recv u 64"), told(-EIO));
        machine.broken = false;
        assert_eq!(machine.step("events u"), "0x5");
        machine.broken = true;
        assert!(
            machine.step("recv u 64").starts_with("8 "),
            "the stranger's"
        );
        machine.unseen = true;
        for line in ["recv u 64", "recv u 64 PEEK", "recvmsg u 64", "read u 64"] {
            assert_eq!(machine.step(line), "EACCES", "{line}");
            assert_eq!(machine.step("waiting u"), "3", "{line}");
        }
        machine.unseen = false;
        assert!(machine.step("recv u 64 PEEK").starts_with("3 "));
        assert!(machine.step("recv u 64").starts_with("3 "));
        assert_eq!(machine.step("recv u 64"), told(-EIO));
        assert_eq!(machine.shown, [STRANGER.1, GATEWAY.1, GATEWAY.1]);
    }
}
