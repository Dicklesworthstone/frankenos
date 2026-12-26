//! Pathname streams within one zone (`unix(7)`, fos-8sgz).
//!
//! A binding has two identities. The spelling returned to the program never
//! changes. A lookup for a new connection uses the inode in the zone's volume.
//! A queue holds the server's end until accept or the last close of the
//! listener. The embedding owns the pipes, the volume and descriptor numbers.

use super::super::{
    linux_abi::common::{
        af::AF_UNIX,
        errno::{
            EAGAIN, ECONNREFUSED, EINVAL, EIO, EISCONN, ENOMEM, ENOTCONN, EOPNOTSUPP,
            EPROTONOSUPPORT, ESOCKTNOSUPPORT,
        },
        layout::sockaddr_un::{STRIDE, SUN_FAMILY, SUN_PATH, SUN_PATH_OFFSET},
        open::{O_CLOEXEC, O_NONBLOCK},
        poll::{POLLHUP, POLLIN, POLLOUT, POLLRDHUP},
        sock::{SOCK_DGRAM, SOCK_PACKET, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOCK_TYPE_MASK},
    },
    socket_pairs::StreamEnd,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// A request with valid flag bits. A pair writes its proposed descriptor
/// numbers between checking the flags and interpreting the type field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request(u64);

impl Request {
    pub fn parse(bits: u32) -> Result<Self, i64> {
        let bits = u64::from(bits);
        if bits & !(O_CLOEXEC | O_NONBLOCK | SOCK_TYPE_MASK) != 0 {
            return Err(-EINVAL);
        }
        Ok(Self(bits & SOCK_TYPE_MASK))
    }

    /// The type that SO_TYPE will report. Linux accepts the family
    /// itself as well as zero for the protocol on these sockets.
    pub fn kind(self, protocol: u32) -> Result<u64, i64> {
        if self.0 > SOCK_PACKET {
            return Err(-EINVAL);
        }
        if protocol != 0 && protocol != u32::from(AF_UNIX) {
            return Err(-EPROTONOSUPPORT);
        }
        match self.0 {
            SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET => Ok(self.0),
            SOCK_RAW => Ok(SOCK_DGRAM),
            _ => Err(-ESOCKTNOSUPPORT),
        }
    }
}

/// Room for the extra zero Linux supplies for a pathname that filled sun_path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Name {
    bytes: [u8; STRIDE + 1],
    len: usize,
}

impl Default for Name {
    fn default() -> Self {
        let mut record = [0; STRIDE];
        SUN_FAMILY.write(&mut record, AF_UNIX.to_le_bytes());
        let mut bytes = [0; STRIDE + 1];
        bytes[..STRIDE].copy_from_slice(&record);
        Self {
            bytes,
            len: SUN_PATH_OFFSET,
        }
    }
}

impl Name {
    /// Decode only the supplied bytes. A family alone asks bind for an
    /// automatic name. Return None for this or an abstract address so the
    /// embedding reports a gap before touching the file system.
    pub fn decode(address: &[u8], bind: bool) -> Result<Option<Self>, i64> {
        if !(SUN_PATH_OFFSET..=STRIDE).contains(&address.len()) {
            return Err(-EINVAL);
        }
        let mut record = [0; STRIDE];
        record[..address.len()].copy_from_slice(address);
        if SUN_FAMILY.read(&record) != AF_UNIX.to_le_bytes() {
            return Err(-EINVAL);
        }
        let supplied = address.len() - SUN_PATH_OFFSET;
        if supplied == 0 && !bind {
            return Err(-EINVAL);
        }
        let name = SUN_PATH.read(&record);
        let end = name.iter().position(|&b| b == 0).unwrap_or(supplied);
        if end == 0 {
            return Ok(None);
        }
        let mut result = Self::default();
        let last = SUN_PATH_OFFSET + end;
        result.bytes[SUN_PATH_OFFSET..last].copy_from_slice(&name[..end]);
        result.len = last + 1;
        Ok(Some(result))
    }

    pub fn is_unnamed(&self) -> bool {
        self.len == SUN_PATH_OFFSET
    }

    /// The original path, relative to the working directory at bind.
    pub fn path(&self) -> &[u8] {
        self.address()[SUN_PATH_OFFSET..]
            .strip_suffix(&[0])
            .unwrap_or_default()
    }

    /// The whole name. Its length is reported even when only a prefix fits.
    pub fn address(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// What the embedding reserved for the end that is waiting for accept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pending {
    pub receive: usize,
    pub send: usize,
}

/// Who is asking, once the path has been resolved and checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Caller {
    Free,
    Listening,
    Connected,
}

/// A blocked connect remembers its wakeup even if the queue fills again.
/// The caller must resolve the name again before joining the queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectWait {
    On(usize),
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wake {
    One,
    All,
}

impl Wake {
    /// In order of parking. A second accept must reach the next caller
    /// even if the first has yet to run.
    pub fn notify<'a>(self, file: usize, waiting: impl Iterator<Item = &'a mut ConnectWait>) {
        for wait in waiting {
            if *wait == ConnectWait::On(file) {
                *wait = ConnectWait::Retry;
                if self == Self::One {
                    break;
                }
            }
        }
    }
}

/// A stream before connect or a listener for its entire life.
#[derive(Debug, Default)]
pub struct Socket {
    name: Name,
    inode: Option<u32>,
    backlog: Option<u32>,
    reads_shut: bool,
    writes_shut: bool,
    waiting: FallibleVec<Pending>,
}

impl Socket {
    pub fn name(&self) -> Name {
        self.name
    }

    /// Commit after the embedding created the node with all permissions checked.
    pub fn bind(&mut self, name: Name, inode: u32) -> Result<(), i64> {
        if name.is_unnamed() || !self.name.is_unnamed() {
            return Err(-EINVAL);
        }
        self.name = name;
        self.inode = Some(inode);
        Ok(())
    }

    /// The volume has lost the last name or reassigned its number. The socket
    /// keeps its name, pending calls and descriptor, but cannot be reached.
    pub fn detach(&mut self, inode: u32) {
        if self.inode == Some(inode) {
            self.inode = None;
        }
    }

    pub fn bound_to(&self, inode: u32) -> bool {
        self.inode == Some(inode)
    }

    pub fn listens(&self) -> bool {
        self.backlog.is_some()
    }

    /// Report an increase so the embedding can wake all blocked callers.
    pub fn listen(&mut self, backlog: u32) -> Result<bool, i64> {
        if self.name.is_unnamed() {
            return Err(-EINVAL);
        }
        // Even a negative backlog, interpreted as unsigned, is bounded
        // by the zone's finite pipe table. Decreasing it drops no callers.
        let old = self.backlog.replace(backlog);
        Ok(old.is_some_and(|was| backlog > was))
    }

    fn full(&self) -> bool {
        self.backlog
            .is_some_and(|limit| self.waiting.len() > limit as usize)
    }

    /// Linux checks the target and whether there is room there even for
    /// a caller that is connected already. Backlog zero admits one.
    pub fn allows(&self, caller: Caller) -> Result<(), i64> {
        if !self.listens() || self.reads_shut {
            return Err(-ECONNREFUSED);
        }
        if self.full() {
            return Err(-EAGAIN);
        }
        match caller {
            Caller::Free => Ok(()),
            Caller::Listening => Err(-EINVAL),
            Caller::Connected => Err(-EISCONN),
        }
    }

    /// A refused allocation changes neither readiness nor the pending queue.
    pub fn enqueue(&mut self, end: Pending, budget: &mut AllocBudget) -> Result<(), i64> {
        self.allows(Caller::Free)?;
        self.waiting.try_push(end, budget).map_err(|_| -ENOMEM)
    }

    /// An exhausted descriptor table leaves the caller here. A copy fault
    /// after taking it closes the new end by the ordinary last-close rule.
    pub fn accept(&mut self) -> Result<Pending, i64> {
        if !self.listens() {
            return Err(-EINVAL);
        }
        let first = *self.waiting.get(0).ok_or(-EAGAIN)?;
        self.waiting.try_remove_range(0..1).map_err(|_| -EIO)?;
        Ok(first)
    }

    pub fn shutdown(&mut self, how: u64) -> Result<(), i64> {
        let (reads, writes) = super::shutdown_directions(how)?;
        self.reads_shut |= reads;
        self.writes_shut |= writes;
        Ok(())
    }

    /// The new peer cannot write if this end had already stopped reading.
    /// A shutdown of writes before connect sent no end to a peer.
    pub fn connection(&self) -> Result<(StreamEnd, StreamEnd), i64> {
        if self.listens() {
            return Err(-EINVAL);
        }
        use super::super::linux_abi::common::shutdown::{SHUT_RD, SHUT_WR};
        let (mut caller, mut server) = (StreamEnd::unix(), StreamEnd::unix());
        if self.reads_shut {
            server.peer_shutdown(caller.shutdown(SHUT_RD as u64)?);
        }
        if self.writes_shut {
            caller.shutdown(SHUT_WR as u64)?;
        }
        Ok((caller, server))
    }

    pub fn events(&self) -> u32 {
        let mut mask = if self.listens() { 0 } else { POLLHUP | POLLOUT };
        if self.reads_shut || !self.waiting.is_empty() {
            mask |= POLLIN;
        }
        if self.reads_shut {
            mask |= POLLRDHUP;
            if self.writes_shut {
                mask |= POLLHUP;
            }
        }
        mask
    }

    pub fn read(&self, count: usize) -> i64 {
        if count == 0 { 0 } else { -EINVAL }
    }

    pub fn send(&self, addressed: bool) -> i64 {
        if addressed { -EOPNOTSUPP } else { -ENOTCONN }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::socket_pairs::Write;
    use super::*;
    use crate::graft_tier0::linux_abi::common::errno::{ECONNRESET, EPIPE};

    #[test]
    fn fos_8sgz_an_altered_result_or_byte_cannot_pass_the_program() {
        use crate::elf_loader::TargetIsa;
        use crate::graft_tier0::linux_calls::Calls;

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            Calls::local_streams(isa, "/data").assert_each_mistake_shows(0);
        }
    }

    fn name(path: &[u8]) -> Name {
        let mut buf = [0; STRIDE];
        SUN_FAMILY.write(&mut buf, AF_UNIX.to_le_bytes());
        let len = SUN_PATH_OFFSET + path.len();
        buf[SUN_PATH_OFFSET..len].copy_from_slice(path);
        Name::decode(&buf[..len], true).unwrap().unwrap()
    }

    #[test]
    fn name_is_the_given_byte_string_until_the_first_zero() {
        let family = AF_UNIX.to_le_bytes();
        let unnamed = Name::default();
        assert_eq!(unnamed.address(), family);
        assert!(unnamed.path().is_empty());
        assert_eq!(Name::decode(&family, true), Ok(None));
        assert_eq!(Name::decode(&family, false), Err(-EINVAL));
        assert_eq!(Name::decode(&family[..1], true), Err(-EINVAL));
        assert_eq!(Name::decode(&[0; STRIDE], true), Err(-EINVAL));
        let mut addr = [0; STRIDE + 1];
        addr[..family.len()].copy_from_slice(&family);
        assert_eq!(Name::decode(&addr[..STRIDE], false), Ok(None));
        assert_eq!(Name::decode(&addr, true), Err(-EINVAL));

        let a = name(b"one\0two");
        assert_eq!(a, name(b"one"));
        assert_eq!(a.path(), b"one");
        for count in 1..=STRIDE - family.len() {
            let end = family.len() + count;
            addr[end - 1] = 0xfe;
            let got = Name::decode(&addr[..end], false).unwrap().unwrap();
            assert_eq!(got.address(), &addr[..=end]);
            assert_eq!(got.path(), &addr[family.len()..end]);
        }
    }

    #[test]
    fn a_woken_caller_no_longer_waits_on_the_file_slot() {
        use ConnectWait::{On, Retry};
        let mut line = [On(8), On(7), On(7), On(8), On(7)];
        Wake::One.notify(7, line.iter_mut());
        assert_eq!(line, [On(8), Retry, On(7), On(8), On(7)]);
        Wake::One.notify(7, line.iter_mut());
        assert_eq!(line, [On(8), Retry, Retry, On(8), On(7)]);
        Wake::All.notify(8, line.iter_mut());
        assert_eq!(line, [Retry, Retry, Retry, Retry, On(7)]);
        Wake::All.notify(7, line.iter_mut());
        assert_eq!(line, [Retry; 5]);
    }

    #[test]
    fn failed_reservation_publishes_nothing_and_zero_backlog_takes_one() {
        let mut listener = Socket::default();
        let mut budget = AllocBudget::fail_on(1);
        let one = Pending {
            receive: 3,
            send: 0,
        };
        let two = Pending {
            receive: 1,
            send: 2,
        };
        assert_eq!(listener.listen(0), Err(-EINVAL));
        assert_eq!(listener.accept(), Err(-EINVAL));
        assert_eq!(listener.events(), POLLHUP | POLLOUT);
        listener.bind(name(b"s"), 9).unwrap();
        assert_eq!(listener.allows(Caller::Free), Err(-ECONNREFUSED));
        assert!(!listener.listen(0).unwrap());
        assert_eq!(listener.enqueue(one, &mut budget), Err(-ENOMEM));
        assert_eq!(listener.events(), 0);
        assert_eq!(listener.accept(), Err(-EAGAIN));
        assert_eq!(listener.allows(Caller::Listening), Err(-EINVAL));
        assert_eq!(listener.allows(Caller::Connected), Err(-EISCONN));
        listener.enqueue(one, &mut budget).unwrap();
        assert_eq!(listener.events(), POLLIN);
        assert_eq!(listener.allows(Caller::Connected), Err(-EAGAIN));
        assert_eq!(listener.enqueue(two, &mut budget), Err(-EAGAIN));
        assert!(listener.full());
        assert!(listener.bound_to(9));
        assert!(!listener.bound_to(8));
        assert!(!listener.listen(0).unwrap());
        assert!(listener.listen(1).unwrap());
        assert!(!listener.full());
        listener.enqueue(two, &mut budget).unwrap();
        assert!(!listener.listen(0).unwrap());
        assert_eq!(listener.accept(), Ok(one));
        assert_eq!(listener.allows(Caller::Free), Err(-EAGAIN));
        assert_eq!(listener.accept(), Ok(two));
        assert_eq!(listener.allows(Caller::Free), Ok(()));
        assert_eq!(listener.events(), 0);
    }

    #[test]
    fn reusing_an_inode_cannot_redirect_a_new_caller_or_lose_a_pending_one() {
        let mut old = Socket::default();
        old.bind(name(b"./sock"), 42).unwrap();
        old.listen(0).unwrap();
        let end = Pending {
            receive: 1,
            send: 0,
        };
        old.enqueue(end, &mut AllocBudget::unlimited()).unwrap();
        old.shutdown(0).unwrap();
        assert_eq!(old.allows(Caller::Free), Err(-ECONNREFUSED));
        assert!(old.full());
        old.detach(41);
        assert!(old.bound_to(42));
        old.detach(42);
        assert!(old.full());
        let mut new = Socket::default();
        new.bind(name(b"other"), 42).unwrap();
        assert!(new.bound_to(42));
        assert!(!old.bound_to(42));
        assert_eq!(old.bind(name(b"again"), 41), Err(-EINVAL));
        assert_eq!(old.name().path(), b"./sock");
        assert_eq!(old.accept(), Ok(end));
        assert!(!old.full());
        assert_eq!(new.allows(Caller::Free), Err(-ECONNREFUSED));
    }

    #[test]
    fn shutdown_before_a_connection_has_no_peer_to_signal() {
        for how in 0..=2 {
            let mut local = Socket::default();
            local.shutdown(how).unwrap();
            let (mut caller, mut server) = local.connection().unwrap();
            assert_eq!(server.events(0, true), POLLOUT);
            assert_eq!(server.read(1, 0), None);
            assert_eq!(server.write(1) == Write::Answer(-EPIPE), how != 1);
            assert_eq!(caller.read(1, 0).is_some(), how != 1);
            assert_eq!(caller.write(1) == Write::Answer(-EPIPE), how != 0);
        }
        let mut listener = Socket::default();
        listener.bind(name(b"listen"), 9).unwrap();
        listener.listen(1).unwrap();
        listener.shutdown(0).unwrap();
        assert_eq!(listener.events(), POLLIN | POLLRDHUP);
        assert_eq!(listener.allows(Caller::Free), Err(-ECONNREFUSED));
        assert_eq!(listener.accept(), Err(-EAGAIN));
    }

    #[test]
    fn last_close_distinguishes_no_accept_from_a_fault_returning_the_name() {
        let (mut pending, _) = Socket::default().connection().unwrap();
        pending.not_accepted();
        assert_eq!(pending.read(1, 0), Some(-ECONNRESET));
        assert_eq!(pending.read(1, 0), Some(0));
        for (unread, first) in [(0, 0), (1, -ECONNRESET)] {
            let (mut caller, _) = Socket::default().connection().unwrap();
            caller.peer_closed(unread);
            assert_eq!(caller.read(1, 0), Some(first));
            assert_eq!(caller.read(1, 0), Some(0));
            assert_eq!(caller.write(1), Write::Answer(-EPIPE));
        }
    }
}
