//! Linux stream messages (fos-kd6q3). A receive may span scheduler turns.
//! Its progress counts bytes already given to the program. Peeking leaves
//! them in the queue, so the next turn starts further along that queue.
//! See tests/linux_stream_flags.txt for Linux results on both architectures.

use super::{Connection, Wire};
use crate::graft_tier0::{
    linux_abi::common::{
        errno::{EAGAIN, ECONNRESET, EISCONN},
        msg::{
            MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_MORE, MSG_NOSIGNAL, MSG_OOB,
            MSG_PEEK, MSG_TRUNC, MSG_WAITALL,
        },
    },
    socket_pairs::StreamEnd,
};

/// The embedding records a gap and refuses the call before touching the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    Urgent,
    ErrorQueue,
    Cork,
    PeekWindow,
    Flags,
}

impl Gap {
    pub fn reason(self) -> &'static str {
        // These names must fit in the 16-byte Witness target.
        match self {
            Self::Urgent => "stream:urgent",
            Self::ErrorQueue => "stream:errqueue",
            Self::Cork => "stream:more",
            Self::PeekWindow => "stream:peek-cap",
            Self::Flags => "stream:flags",
        }
    }
}

/// An addressed send on a connected AF_UNIX pair returns EISCONN.
/// The dispatcher handles DONTWAIT and NOSIGNAL.
pub fn sending(flags: u64, named_unix: bool) -> Result<Option<i64>, Gap> {
    if flags & MSG_OOB != 0 {
        Err(Gap::Urgent)
    } else if flags & MSG_MORE != 0 {
        Err(Gap::Cork)
    } else if flags & !(MSG_NOSIGNAL | MSG_DONTWAIT) != 0 {
        Err(Gap::Flags)
    } else {
        Ok(named_unix.then_some(-EISCONN))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Receive(u64);

pub fn receiving(flags: u64) -> Result<Receive, Gap> {
    const IMPLEMENTED: u64 = MSG_PEEK | MSG_WAITALL | MSG_DONTWAIT | MSG_TRUNC | MSG_CMSG_CLOEXEC;
    if flags & MSG_OOB != 0 {
        Err(Gap::Urgent)
    } else if flags & MSG_ERRQUEUE != 0 {
        Err(Gap::ErrorQueue)
    } else if flags & !IMPLEMENTED != 0 {
        Err(Gap::Flags)
    } else {
        Ok(Receive(flags))
    }
}

/// The Internet and local transports own their bytes in different places.
pub enum Source<'a> {
    Internet(&'a mut Connection, Wire),
    Pair(&'a mut StreamEnd, usize),
}

impl Source<'_> {
    /// What would follow the queued bytes? Take the pending error only
    /// when a call actually sees it. In particular a TCP read returning a
    /// prefix leaves ECONNRESET pending for the next read.
    fn after_bytes(&mut self, take: bool) -> Option<i64> {
        match self {
            Self::Internet(is, wire) => {
                let empty = Wire { ready: 0, ..*wire };
                if take {
                    is.read(1, empty)
                } else {
                    let mut snapshot = **is;
                    snapshot.read(1, empty)
                }
            }
            Self::Pair(end, _) if take => end.read(1, 0),
            Self::Pair(end, _) => (**end).clone().read(1, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Answer(i64),
    Wait,
    Move(Piece),
}

/// Work for this turn. Only a successful user copy permits advancing
/// the queue. TCP TRUNC skips the copy even though the count is real.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub offset: usize,
    pub count: usize,
    pub copy: bool,
    pub consume: bool,
    pub wait_after: bool,
    clear_reset: bool,
}

impl Piece {
    /// Only a delivered short read can have reached the reset after the
    /// data. A bad user pointer leaves that pending error untouched.
    pub fn delivered(self, end: &mut StreamEnd, moved: usize) {
        if self.clear_reset && moved == self.count {
            end.take_error();
        }
    }
}

impl Receive {
    /// No descriptors are transferred. Linux still reflects CLOEXEC in msg_flags.
    pub fn result_flags(self) -> u32 {
        (self.0 & MSG_CMSG_CLOEXEC) as u32
    }

    pub fn peeks(self) -> bool {
        self.0 & MSG_PEEK != 0
    }

    /// A blocking TCP peek cannot free space while waiting for the
    /// remaining bytes. Refuse an impossible wait before the first copy.
    pub fn check_window(self, want: usize, capacity: usize) -> Result<(), Gap> {
        if self.peeks() && self.0 & (MSG_DONTWAIT | MSG_WAITALL) == MSG_WAITALL && want > capacity {
            Err(Gap::PeekWindow)
        } else {
            Ok(())
        }
    }

    /// Decide one turn before exposing any bytes. `done` is the length of
    /// the prefix delivered in earlier turns of this call.
    pub fn next(self, mut source: Source<'_>, want: usize, done: usize, may_wait: bool) -> Next {
        if done >= want {
            return Next::Answer(done as i64);
        }
        let (unix, ready) = match &source {
            Source::Pair(end, ready) => (end.is_unix(), *ready),
            Source::Internet(_, wire) => (false, wire.ready),
        };
        let peek = self.peeks();
        let offset = if peek { done } else { 0 };
        if offset > ready {
            // Another reader took some of the bytes already shown to us.
            return Next::Answer(done as i64);
        }
        let count = (want - done).min(ready.saturating_sub(offset));
        let can_wait = may_wait && self.0 & MSG_DONTWAIT == 0;
        if count == 0 {
            if let Some(n) = source.after_bytes(done == 0 || (unix && !peek)) {
                return Next::Answer(if done == 0 { n } else { done as i64 });
            }
            return if can_wait {
                Next::Wait
            } else if done > 0 {
                Next::Answer(done as i64)
            } else {
                Next::Answer(-EAGAIN)
            };
        }
        // On AF_UNIX a peek returns the bytes at hand even with WAITALL.
        let short = count < want - done && self.0 & MSG_WAITALL != 0 && !(unix && peek);
        let end = if short {
            source.after_bytes(false)
        } else {
            None
        };
        Next::Move(Piece {
            offset,
            count,
            copy: unix || self.0 & MSG_TRUNC == 0,
            consume: !peek,
            wait_after: short && can_wait && end.is_none(),
            // A short AF_UNIX WAITALL takes the reset even with DONTWAIT.
            // Leave it alone if a user address fault cuts the copy short.
            clear_reset: unix && end == Some(-ECONNRESET),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graft_tier0::{linux_abi::common::errno::EPIPE, socket_pairs::Write};
    use alloc::{
        collections::BTreeSet,
        format,
        string::{String, ToString},
        vec::Vec,
    };

    const LINUX: &str = include_str!("../../../tests/linux_stream_flags.txt");

    enum Link {
        Local(StreamEnd),
        Internet(Connection, bool),
    }

    struct Socket {
        link: Link,
        bytes: Vec<u8>,
        signals: usize,
    }

    fn result(n: i64) -> String {
        match -n {
            ECONNRESET => "ECONNRESET".to_string(),
            EPIPE => "EPIPE".to_string(),
            EISCONN => "EISCONN".to_string(),
            EAGAIN => "EAGAIN".to_string(),
            _ => n.to_string(),
        }
    }

    impl Socket {
        fn new(family: &str, state: &str, external: bool) -> Self {
            let fin = matches!(state, "fin" | "fin-data");
            let reset = matches!(state, "reset" | "reset-data");
            let mut bytes = Vec::new();
            match state {
                "some" | "fin-data" | "reset-data" | "signal" | "complete" => bytes.extend(b"abc"),
                "full" => bytes.extend(b"abcdefg"),
                "fault" => bytes.extend(b"abcde"),
                "fin" | "reset" | "empty" | "open" | "shut" => {}
                _ => panic!("unknown starting state {state}"),
            }
            let link = if external {
                assert_eq!(family, "tcp");
                let mut is = Connection::accepted();
                if reset {
                    is.failed(ECONNRESET, Wire::default());
                }
                if state == "shut" {
                    is.shutdown(1, Wire::default()).unwrap();
                }
                Link::Internet(is, fin)
            } else {
                let make = match family {
                    "tcp" => StreamEnd::loopback,
                    "unix" => StreamEnd::unix,
                    _ => panic!("unknown family {family}"),
                };
                let mut end = make();
                if fin {
                    end.peer_shutdown(make().shutdown(1).unwrap());
                }
                if reset {
                    end.peer_closed(1);
                }
                if state == "shut" {
                    end.shutdown(1).unwrap();
                }
                Link::Local(end)
            };
            Self {
                link,
                bytes,
                signals: 0,
            }
        }

        fn source(&mut self) -> Source<'_> {
            let ready = self.bytes.len();
            match &mut self.link {
                Link::Internet(is, ended) => Source::Internet(
                    is,
                    Wire {
                        ready,
                        ended: *ended,
                        room: true,
                    },
                ),
                Link::Local(end) => Source::Pair(end, ready),
            }
        }

        fn error(&mut self) -> String {
            result(-match &mut self.link {
                Link::Local(end) => end.take_error(),
                Link::Internet(is, _) => is.take_error(),
            })
        }

        fn ordinary(&mut self) -> String {
            match Receive::default().next(self.source(), 8, 0, false) {
                Next::Answer(0) => "eof".to_string(),
                Next::Answer(n) => result(n),
                Next::Move(piece) => hex(&self.bytes[..piece.count]),
                Next::Wait => "wait".to_string(),
            }
        }

        fn recv(&mut self, how: Receive, form: &str, state: &str, blocking: bool) -> String {
            let mut buffer = [b'.'; 5];
            let mut done = 0;
            // One step before the sender or signal and at most one afterwards.
            for turn in 0..2 {
                let step = how.next(self.source(), buffer.len(), done, blocking);
                let waiting = match step {
                    Next::Answer(n) if n < 0 => return result(n),
                    Next::Answer(n) => {
                        assert_eq!(n, done as i64);
                        false
                    }
                    Next::Wait => true,
                    Next::Move(piece) => {
                        if piece.copy {
                            if state == "fault" {
                                assert_eq!((form, done, piece.count), ("recvmsg", 0, 5));
                                // The second iovec is read-only. Fail before
                                // committing this transfer to the stream.
                                buffer[..2].copy_from_slice(&self.bytes[..2]);
                                return format!("EFAULT/{}", hex(&buffer));
                            }
                            buffer[done..done + piece.count].copy_from_slice(
                                &self.bytes[piece.offset..piece.offset + piece.count],
                            );
                        }
                        if piece.consume {
                            self.bytes.drain(..piece.count);
                        }
                        if let Link::Local(end) = &mut self.link {
                            piece.delivered(end, piece.count);
                        }
                        done += piece.count;
                        piece.wait_after
                    }
                };
                if state == "complete" && turn == 0 {
                    self.bytes.extend(b"de");
                }
                if !waiting {
                    break;
                }
                match state {
                    "complete" if turn == 0 => {}
                    "signal" => {
                        self.signals += 1;
                        break;
                    }
                    _ => return "wait".to_string(),
                }
            }
            let mut text = format!("{done}/{}", hex(&buffer));
            if form == "recvmsg" && how.result_flags() != 0 {
                text.push_str(&format!("/{:#x}", how.result_flags()));
            }
            text
        }

        fn receive_calls(
            &mut self,
            flags: u64,
            form: &str,
            state: &str,
            original: u64,
        ) -> Result<String, Gap> {
            let how = receiving(flags)?;
            let waiting = matches!(state, "complete" | "signal");
            let blocking = waiting || original & MSG_DONTWAIT != 0;
            let first = self.recv(how, form, state, blocking);
            Ok(if waiting {
                format!(
                    "{first} {} {} signals={}",
                    self.ordinary(),
                    self.error(),
                    self.signals
                )
            } else if state == "fault" {
                format!("{first} {} {}", self.ordinary(), self.error())
            } else {
                let second = self.recv(how, form, state, blocking);
                format!("{first} {second} {} {}", self.ordinary(), self.error())
            })
        }
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for b in bytes {
            write!(out, "{b:02x}").unwrap();
        }
        out
    }

    impl Socket {
        fn send_call(&mut self, flags: u64, named_unix: bool, shut: bool) -> Result<String, Gap> {
            let n = if let Some(n) = sending(flags, named_unix)? {
                n
            } else {
                match &mut self.link {
                    Link::Internet(is, _) => is.write(1, Wire::default()).unwrap_or(1),
                    Link::Local(end) => match end.write(1) {
                        Write::Answer(n) => n,
                        Write::Send => 1,
                        Write::Lost => panic!("no FIN in this source sequence"),
                    },
                }
            };
            let delivered = match (n, shut) {
                (1, _) => "data/78",
                (_, true) => "none",
                _ => "EAGAIN",
            };
            let signal = usize::from(n == -EPIPE && flags & MSG_NOSIGNAL == 0);
            Ok(format!("{} {delivered} {signal}", result(n)))
        }
    }

    fn flag(name: &str) -> u64 {
        match name {
            "plain" => 0,
            "DONTWAIT" => MSG_DONTWAIT,
            "WAITALL" => MSG_WAITALL,
            "PEEK" => MSG_PEEK,
            "TRUNC" => MSG_TRUNC,
            "CMSG_CLOEXEC" => MSG_CMSG_CLOEXEC,
            "NOSIGNAL" => MSG_NOSIGNAL,
            "MORE" => MSG_MORE,
            "OOB" => MSG_OOB,
            "ERRQUEUE" => MSG_ERRQUEUE,
            _ => panic!("unknown registered flag {name}"),
        }
    }

    /// Four send options have no admitted constant in Graft. Check *every*
    /// bit outside the vocabulary, without guessing those four numbers.
    fn all_other_send_bits() -> impl Iterator<Item = u64> {
        let known = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE | MSG_OOB;
        (0..u64::BITS)
            .map(|bit| 1_u64 << bit)
            .filter(move |bit| bit & known == 0)
    }

    fn replay(ignore: &str) -> (usize, usize, usize) {
        let mut seen = BTreeSet::new();
        let (mut answered, mut refused, mut differences) = (0, 0, 0);
        for line in LINUX
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let mut fields = line.splitn(5, ' ');
            let family = fields.next().unwrap();
            let state = fields.next().unwrap();
            let forms = fields.next().unwrap();
            let names = fields.next().unwrap();
            let expected = fields.next().unwrap();
            let gap = match names {
                "CONFIRM" | "DONTROUTE" | "EOR" | "FASTOPEN" => Some(Gap::Flags),
                "MORE" => Some(Gap::Cork),
                "OOB" => Some(Gap::Urgent),
                "ERRQUEUE" => Some(Gap::ErrorQueue),
                _ => None,
            };
            for form in forms.split(',') {
                assert!(seen.insert((family, state, form, names)));
                let send = matches!(form, "send" | "sendto" | "sendmsg");
                assert!(send || matches!(form, "recv" | "recvfrom" | "recvmsg"));
                assert_eq!(send, matches!(state, "open" | "shut"));
                let original = if gap == Some(Gap::Flags) {
                    assert!(send);
                    // The actual bit is among these. Every possible encoding must refuse.
                    assert!(
                        all_other_send_bits().all(|bit| sending(bit, false) == Err(Gap::Flags))
                    );
                    all_other_send_bits().next().unwrap()
                } else {
                    names.split('+').map(flag).fold(0, |all, bit| all | bit)
                };
                let flags = if names.split('+').any(|name| name == ignore) {
                    if gap == Some(Gap::Flags) {
                        0
                    } else {
                        original & !flag(ignore)
                    }
                } else {
                    original
                };
                for external in [false, true] {
                    if family == "unix" && external {
                        continue;
                    }
                    let mut socket = Socket::new(family, state, external);
                    let before = socket.bytes.clone();
                    let answer = if send {
                        socket.send_call(
                            flags,
                            family == "unix" && form == "sendto",
                            state == "shut",
                        )
                    } else {
                        socket.receive_calls(flags, form, state, original)
                    };
                    let matches = match (&answer, gap) {
                        (Err(why), Some(reason)) => *why == reason && before == socket.bytes,
                        (Ok(actual), None) => actual == expected,
                        _ => false,
                    };
                    if !matches {
                        assert!(
                            !ignore.is_empty(),
                            "{line} {form} Internet={external} got {answer:?}"
                        );
                        differences += 1;
                    }
                    if gap.is_some() {
                        refused += 1;
                    } else {
                        answered += 1;
                    }
                }
            }
        }
        assert_eq!(seen.len(), 688);
        (answered, refused, differences)
    }

    #[test]
    fn fos_kd6q3_stream_flags_match_linux_or_identify_the_gap() {
        // Each TCP observation runs against an Internet connection and a
        // loopback pair. The AF_UNIX observations run on a socket pair.
        assert_eq!(replay(""), (798, 234, 0));
    }

    #[test]
    fn fos_kd6q3_no_flag_can_be_dropped_silently() {
        for flag in [
            "PEEK",
            "WAITALL",
            "DONTWAIT",
            "TRUNC",
            "CMSG_CLOEXEC",
            "NOSIGNAL",
            "MORE",
            "OOB",
            "ERRQUEUE",
            "CONFIRM",
            "EOR",
            "DONTROUTE",
            "FASTOPEN",
        ] {
            assert!(replay(flag).2 > 0, "accepted an ignored {flag}");
        }
    }

    #[test]
    fn fos_kd6q3_a_peek_cannot_wait_past_its_own_window() {
        let hold = receiving(MSG_PEEK | MSG_WAITALL).unwrap();
        assert_eq!(hold.check_window(5, 4), Err(Gap::PeekWindow));
        assert_eq!(hold.check_window(4, 4), Ok(()));
        for flags in [MSG_PEEK, MSG_WAITALL, MSG_PEEK | MSG_WAITALL | MSG_DONTWAIT] {
            assert_eq!(receiving(flags).unwrap().check_window(5, 4), Ok(()));
        }
        let mut end = StreamEnd::loopback();
        assert_eq!(
            hold.next(Source::Pair(&mut end, 2), 5, 3, true),
            Next::Answer(3)
        );
        assert_eq!(hold.next(Source::Pair(&mut end, 3), 5, 3, true), Next::Wait);
    }

    #[test]
    fn fos_kd6q3_a_failed_copy_cannot_consume_a_reset() {
        let mut end = StreamEnd::unix();
        end.peer_closed(1);
        let how = receiving(MSG_WAITALL).unwrap();
        let Next::Move(piece) = how.next(Source::Pair(&mut end, 3), 5, 0, true) else {
            panic!("expected data before reset")
        };
        for copied in 0..3 {
            piece.delivered(&mut end, copied);
            assert_eq!(end.clone().take_error(), ECONNRESET);
        }
        piece.delivered(&mut end, 3);
        assert_eq!(end.take_error(), 0);
    }
}
