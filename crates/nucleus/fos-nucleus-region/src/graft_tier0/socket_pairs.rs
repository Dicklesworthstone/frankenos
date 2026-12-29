//! How a local stream ends (fos-uuabw, plan §14.2). Each receiving pipe
//! owns one end. The other end can be waiting in a listener, so reporting
//! its loss must not depend on finding an open descriptor for it.
//!
//! The embedding owns the bytes. This decides when to give them out, when
//! to wait, and which call learns of a loss. See tests/linux_socket_pairs.txt
//! and scripts/probe_linux_connections.py for the two Linux observations.

use super::linux_abi::common::{
    errno::{ECONNRESET, EPIPE},
    poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP},
};
use super::stream_calls::{Connection, Wire};

/// What one end told the other through shutdown. Neither side gives
/// up its pipe slots until the last reference to the open file goes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Shutdown {
    reads: bool,
    writes: bool,
}

impl Shutdown {
    fn add(&mut self, other: Self) {
        self.reads |= other.reads;
        self.writes |= other.writes;
    }

    fn both(self) -> bool {
        self.reads && self.writes
    }
}

#[derive(Clone, Debug)]
enum Local {
    Tcp(Connection),
    Unix { shut: Shutdown, reset: bool },
}

#[derive(Clone, Debug)]
pub struct StreamEnd {
    local: Local,
    peer: Shutdown,
    /// The peer closed, and what it had not read went with it.
    gone: bool,
}

/// Decide before copying from the program. A failed copy must not
/// manufacture the error that follows a successful write after a FIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Write {
    Answer(i64),
    Send,
    /// The first write after an ordinary end can succeed. After accepting
    /// its bytes call [`StreamEnd::lost_write`] instead of enqueueing them.
    Lost,
}

impl StreamEnd {
    /// Unix and loopback sockets share pipes but answer different message flags.
    pub fn is_unix(&self) -> bool {
        matches!(self.local, Local::Unix { .. })
    }

    pub fn loopback() -> Self {
        Self {
            local: Local::Tcp(Connection::accepted()),
            peer: Shutdown::default(),
            gone: false,
        }
    }

    pub fn unix() -> Self {
        Self {
            local: Local::Unix {
                shut: Shutdown::default(),
                reset: false,
            },
            peer: Shutdown::default(),
            gone: false,
        }
    }

    fn wire(&self, ready: usize, room: bool) -> Wire {
        Wire {
            ready,
            ended: self.peer.writes,
            room: room || self.peer.both(),
        }
    }

    /// A listener disappeared or stopped accepting before this caller
    /// was accepted. No request bytes are needed for a reset in this case.
    pub fn not_accepted(&mut self) {
        self.gone = true;
        self.reset();
    }

    fn reset(&mut self) {
        let wire = self.wire(0, false);
        match &mut self.local {
            // An earlier FIN still ends the read. Connection records EPIPE
            // instead of ECONNRESET when the FIN preceded the loss.
            Local::Tcp(is) => is.failed(ECONNRESET, wire),
            Local::Unix { reset, .. } => {
                *reset = true;
                self.peer.writes = true;
            }
        }
        self.peer.reads = true;
    }

    /// `unread` is what the departing peer did not take from its own pipe,
    /// never the number of bytes that it left here for us.
    pub fn peer_closed(&mut self, unread: usize) {
        self.gone = true;
        if unread > 0 {
            self.reset();
        } else {
            self.peer = Shutdown {
                reads: true,
                writes: true,
            };
        }
    }

    /// Shut this end down. Deliver the change to its peer if still present.
    pub fn shutdown(&mut self, how: u64) -> Result<Shutdown, i64> {
        let (reads, writes) = super::stream_calls::shutdown_directions(how)?;
        let change = Shutdown { reads, writes };
        let wire = self.wire(0, false);
        match &mut self.local {
            Local::Tcp(is) => {
                is.shutdown(how, wire)?;
            }
            Local::Unix { shut, .. } => shut.add(change),
        }
        Ok(change)
    }

    pub fn peer_shutdown(&mut self, change: Shutdown) {
        self.peer.add(change);
    }

    /// Negative errno, zero for end of stream, or None to take buffered
    /// bytes or wait. The byte count must come from the receive pipe.
    pub fn read(&mut self, want: usize, ready: usize) -> Option<i64> {
        let wire = self.wire(ready, false);
        match &mut self.local {
            Local::Tcp(is) => is.read(want, wire),
            Local::Unix { shut, reset } => {
                if want == 0 {
                    Some(0)
                } else if ready > 0 {
                    None
                } else if core::mem::take(reset) {
                    Some(-ECONNRESET)
                } else {
                    (shut.reads || self.peer.writes).then_some(0)
                }
            }
        }
    }

    pub fn write(&mut self, want: usize) -> Write {
        let wire = self.wire(0, true);
        match &mut self.local {
            Local::Tcp(is) => match is.write(want, wire) {
                Some(n) => Write::Answer(n),
                None if self.peer.both() => Write::Lost,
                None => Write::Send,
            },
            // The write gets EPIPE, leaving a reset for a read or SO_ERROR.
            Local::Unix { shut, .. } if shut.writes || self.peer.reads => Write::Answer(-EPIPE),
            Local::Unix { .. } => Write::Send,
        }
    }

    pub fn lost_write(&mut self) {
        let wire = self.wire(0, false);
        if let Local::Tcp(is) = &mut self.local {
            is.failed(EPIPE, wire);
        }
    }

    pub fn take_error(&mut self) -> i64 {
        match &mut self.local {
            Local::Tcp(is) => is.take_error(),
            Local::Unix { reset, .. } => {
                if core::mem::take(reset) {
                    ECONNRESET
                } else {
                    0
                }
            }
        }
    }

    /// The full readiness mask, before the caller's interest bits are applied.
    pub fn events(&self, ready: usize, room: bool) -> u32 {
        match &self.local {
            Local::Tcp(is) => is.events(self.wire(ready, room)),
            Local::Unix { shut, reset } => {
                let end = shut.reads || self.peer.writes;
                let broken = shut.writes || self.peer.reads;
                let mut events = if *reset { POLLERR } else { 0 };
                if end {
                    events |= POLLRDHUP;
                }
                if end || ready > 0 {
                    events |= POLLIN;
                }
                // Whoever may not write any more hears so when it writes. A pair
                // that is full stays so until its bytes are read or its peer closes.
                if room || self.gone {
                    events |= POLLOUT;
                }
                if end && broken {
                    events |= POLLHUP;
                }
                events
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{
        format,
        string::{String, ToString},
    };

    const LINUX: &str = include_str!("../../tests/linux_socket_pairs.txt");

    #[derive(PartialEq, Eq, Clone, Copy, Debug)]
    enum Fault {
        None,
        DropReply,
        RepeatFirstByte,
        LosePartialRequest,
        ForgetPending,
        CloseOnShutdown,
        ResetAfterFin,
        ConsumeOnPoll,
        PeekError,
        UnixAsTcp,
        BypassWrite,
        ClearBeforeRecv,
    }

    /// Run the calls in file order, stopping at the first different answer.
    /// Inject mistakes into delivery and lifetime rather than changing an
    /// expected answer. Nothing in the protocol knows which case is running.
    fn replay(line: &str, fault: Fault) -> Option<String> {
        let mut fields = line.split_ascii_whitespace();
        let family = fields.next().unwrap();
        let ending = fields.next().unwrap();
        let unread = match fields.next().unwrap() {
            "unread" => 2,
            "partial" => usize::from(fault != Fault::LosePartialRequest),
            "none" | "drained" => 0,
            other => panic!("request {other}"),
        };
        let mut bytes: &[u8] = match fields.next().unwrap() {
            "abc" => b"abc",
            "none" => &[],
            other => panic!("reply {other}"),
        };
        let make = || match family {
            "unix" if fault != Fault::UnixAsTcp => StreamEnd::unix(),
            "unix" | "tcp" | "pending" => StreamEnd::loopback(),
            other => panic!("family {other}"),
        };
        let (mut caller, mut peer) = (make(), make());
        match ending {
            "close" => {}
            "stop" if family == "pending" => {}
            "half" | "finish" | "both" | "both-close" => {
                let how = if matches!(ending, "half" | "finish") {
                    1
                } else {
                    2
                };
                let change = peer.shutdown(how).unwrap();
                if !(fault == Fault::ResetAfterFin && ending == "finish") {
                    caller.peer_shutdown(change);
                }
            }
            _ => panic!("ending {ending}"),
        }
        if family == "pending" && fault != Fault::ForgetPending {
            caller.not_accepted();
        } else if matches!(ending, "close" | "stop" | "finish" | "both-close")
            || fault == Fault::CloseOnShutdown
        {
            caller.peer_closed(unread);
        }
        if fault == Fault::DropReply && unread > 0 {
            bytes = &[];
        }
        let mut calls = 0;
        for word in fields {
            calls += 1;
            let (call, expected) = word.split_once('=').unwrap();
            let actual = match call {
                "poll" => {
                    if fault == Fault::ConsumeOnPoll {
                        caller.take_error();
                    }
                    format!("{:#x}", caller.events(bytes.len(), true))
                }
                "error" if fault == Fault::PeekError => answer(-caller.clone().take_error()),
                "error" => answer(-caller.take_error()),
                "write" if fault == Fault::BypassWrite => match caller.clone().write(1) {
                    Write::Answer(n) => answer(n),
                    _ => "1".to_string(),
                },
                "write" => match caller.write(1) {
                    Write::Answer(n) => answer(n),
                    Write::Send => "1".to_string(),
                    Write::Lost => {
                        caller.lost_write();
                        "1".to_string()
                    }
                },
                _ => {
                    let (name, count) = call.split_once('/').unwrap();
                    assert!(matches!(name, "read" | "recvfrom"));
                    if fault == Fault::ClearBeforeRecv && name == "recvfrom" {
                        caller.take_error();
                    }
                    let count = count.parse().unwrap();
                    match caller.read(count, bytes.len()) {
                        Some(0) => "eof".to_string(),
                        Some(n) => answer(n),
                        None if bytes.is_empty() => "EAGAIN".to_string(),
                        None => {
                            let (taken, rest) = bytes.split_at(count.min(bytes.len()));
                            if fault != Fault::RepeatFirstByte || count != 1 {
                                bytes = rest;
                            }
                            taken.iter().map(|b| format!("{b:02x}")).collect()
                        }
                    }
                }
            };
            if actual != expected {
                return Some(format!(
                    "{call} gave {actual}, expected {expected} in {line}"
                ));
            }
        }
        assert!(calls >= 8);
        assert!(bytes.is_empty());
        None
    }

    fn answer(n: i64) -> String {
        match -n {
            ECONNRESET => "ECONNRESET".to_string(),
            EPIPE => "EPIPE".to_string(),
            _ => n.to_string(),
        }
    }

    fn rows() -> impl Iterator<Item = &'static str> {
        LINUX
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
    }

    #[test]
    fn fos_uuabw_both_kinds_of_stream_answer_the_linux_calls_in_order() {
        let mut calls = 0;
        let mut families = [0; 3];
        for line in rows() {
            if let Some(why) = replay(line, Fault::None) {
                panic!("{why}");
            }
            calls += line.split_ascii_whitespace().count() - 4;
            families[match line.split_ascii_whitespace().next().unwrap() {
                "pending" => 0,
                "tcp" => 1,
                "unix" => 2,
                other => panic!("family {other}"),
            }] += 1;
        }
        assert_eq!((calls, families), (1016, [8, 52, 52]));
    }

    /// What Linux 6.12 shows of an end after it wrote until its peer had no more room,
    /// the same for a stream and for `SOCK_SEQPACKET` (fos-6ne5g).
    #[test]
    fn fos_6ne5g_a_full_pair_takes_more_only_after_its_peer_closed() {
        const ENDED: u32 = POLLIN | POLLRDHUP;
        const LOST: u32 = ENDED | POLLHUP | POLLERR | POLLOUT;
        for (own, peers, closes, shows) in [
            (None, None, false, 0),
            (Some(0), None, false, ENDED),
            (Some(1), None, false, 0),
            (Some(2), None, false, ENDED | POLLHUP),
            (None, Some(0), false, 0),
            (None, Some(1), false, ENDED),
            (None, Some(2), false, ENDED | POLLHUP),
            (Some(0), Some(0), false, ENDED | POLLHUP),
            (Some(1), Some(0), false, 0),
            (Some(1), Some(1), false, ENDED | POLLHUP),
            (None, None, true, LOST),
            (Some(1), None, true, LOST),
            (None, Some(2), true, LOST),
        ] {
            let mut end = StreamEnd::unix();
            if let Some(how) = own {
                end.shutdown(how).unwrap();
            }
            if let Some(how) = peers {
                end.peer_shutdown(StreamEnd::unix().shutdown(how).unwrap());
            }
            if closes {
                end.peer_closed(1);
            }
            let steps = (own, peers, closes);
            assert_eq!(end.events(0, false), shows, "{steps:?}");
        }
    }

    #[test]
    fn audit_unix_not_accepted_reports_pollout_even_when_buffer_full() {
        let mut end = StreamEnd::unix();
        end.not_accepted();
        let events = end.events(0, false);
        assert_eq!(
            events,
            POLLIN | POLLRDHUP | POLLHUP | POLLERR | POLLOUT,
            "not_accepted unix socket must report POLLOUT even when send pipe has no room"
        );
    }

    #[test]
    fn fos_uuabw_each_fault_changes_a_recorded_call() {
        for (prefix, fault) in [
            ("tcp close unread abc", Fault::DropReply),
            ("tcp close unread abc", Fault::RepeatFirstByte),
            ("tcp close partial", Fault::LosePartialRequest),
            ("pending close", Fault::ForgetPending),
            ("pending stop", Fault::ForgetPending),
            ("tcp both ", Fault::CloseOnShutdown),
            ("tcp finish", Fault::ResetAfterFin),
            ("tcp close unread", Fault::ConsumeOnPoll),
            ("tcp close unread", Fault::PeekError),
            ("unix close unread", Fault::UnixAsTcp),
            ("tcp close unread", Fault::BypassWrite),
            ("tcp close unread", Fault::ClearBeforeRecv),
        ] {
            assert!(
                rows().any(|s| s.starts_with(prefix) && replay(s, fault).is_some()),
                "missed {fault:?} on {prefix}"
            );
        }
    }
}
