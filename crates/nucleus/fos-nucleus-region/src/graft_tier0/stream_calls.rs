//! Stream sockets, shared across embeddings (plan §14.2).
//! See [`local`] for connections within one zone (`unix(7)`).
//!
//! Over IPv4 (`tcp(7)`, `fos-zqnn7`) a
//! [`Connection`] remembers what the socket has been through. The embedding
//! has the connection itself, tells this when it is there or has come to
//! nothing, and waits where a call has no answer yet.
//!
//! A running Linux was asked about each rule and about their order. The
//! questions and answers are in `tests/linux_connections.txt`.

pub mod local;
pub mod messages;

use super::linux_abi::common::{
    errno::{ECONNABORTED, ECONNRESET, EINVAL, EISCONN, ENOTCONN, EPIPE},
    poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP},
};

/// shutdown(2) takes an int even when the syscall register is wider.
/// Return the directions ended by this call, in receive, send order.
/// A failed decode must leave both the socket and its waiters untouched.
pub fn shutdown_directions(how: u64) -> Result<(bool, bool), i64> {
    use super::linux_abi::common::shutdown::{SHUT_RD, SHUT_RDWR, SHUT_WR};
    match how as i32 {
        SHUT_RD => Ok((true, false)),
        SHUT_WR => Ok((false, true)),
        SHUT_RDWR => Ok((true, true)),
        _ => Err(-EINVAL),
    }
}

/// How far the socket's connection is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    /// There is none.
    #[default]
    None,
    /// The socket waits for others that connect to it.
    Listening,
    /// The peer has not answered yet.
    Asking,
    Open,
    /// It came to nothing, or it was reset.
    Over,
}

/// What the embedding knows of the peer's side of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wire {
    /// The bytes that wait to be read.
    pub ready: usize,
    /// The peer sends no more.
    pub ended: bool,
    /// More can be sent now.
    pub room: bool,
}

/// What `connect` has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// Begin a connection to the place that the call names.
    Begin,
    /// Wait for the one that has begun, whatever place the call names.
    GoOn,
    Answer(i64),
}

/// What a socket for connections has been through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Connection {
    phase: Phase,
    /// No `connect` has told yet what became of the connection.
    untold: bool,
    /// A `shutdown` ended the listening, or it came between the end of a
    /// connection and the `connect` that would have told of it. No connection
    /// can begin.
    stuck: bool,
    /// There has been a connection, so the socket cannot listen any more.
    used: bool,
    reads_shut: bool,
    writes_shut: bool,
    /// The peer has been told that no more follows.
    finished: bool,
    /// Told once, by whichever call comes first.
    error: Option<i64>,
}

impl Connection {
    /// One that a peer asked for and has.
    pub fn accepted() -> Self {
        Self {
            phase: Phase::Open,
            used: true,
            ..Self::default()
        }
    }

    pub fn listens(&self) -> bool {
        self.phase == Phase::Listening
    }

    /// Whether the peer has not answered yet.
    pub fn asks(&self) -> bool {
        self.phase == Phase::Asking
    }

    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open
    }

    /// Whether a `shutdown` has ended the writing.
    pub fn writes_no_more(&self) -> bool {
        self.writes_shut
    }

    /// Whether the program neither reads nor writes any more. If the peer says
    /// more then, that ends the connection with a reset.
    pub fn hears_no_more(&self) -> bool {
        self.reads_shut && self.finished
    }

    /// Whether there is no connection, and nothing left to say of one.
    pub fn is_unconnected(&self) -> bool {
        self.phase == Phase::None
    }

    /// Whether nothing comes or goes any more.
    fn over(&self, wire: Wire) -> bool {
        self.phase == Phase::Over || (self.finished && wire.ended)
    }

    /// Whether the socket has a peer, and so `getpeername` a name.
    pub fn has_peer(&self, wire: Wire) -> bool {
        self.phase == Phase::Open && !self.over(wire)
    }

    /// `again` is for a call that has waited and is made again. It is about the
    /// connection that it waited for and never begins another one. If a second
    /// call waited too, or a `shutdown` ended the wait, one of them is told why
    /// and the others get `EPIPE`, without a signal.
    pub fn connect(&mut self, wire: Wire, again: bool) -> Attempt {
        let errno = match self.phase {
            _ if self.stuck => EINVAL,
            Phase::None if again => self.error.take().unwrap_or(EPIPE),
            Phase::None => return Attempt::Begin,
            Phase::Asking => return Attempt::GoOn,
            Phase::Over if self.untold => {
                let errno = self.error.unwrap_or(ECONNABORTED);
                *self = Self {
                    used: true,
                    ..Self::default()
                };
                errno
            }
            Phase::Open if again || (self.untold && !self.over(wire)) => {
                self.untold = false;
                return Attempt::Answer(0);
            }
            Phase::Listening | Phase::Open | Phase::Over => EISCONN,
        };
        Attempt::Answer(-errno)
    }

    /// The peer has been asked for a connection.
    pub fn begun(&mut self) {
        (self.phase, self.untold, self.used) = (Phase::Asking, true, true);
        self.error = None;
    }

    /// The peer has agreed.
    pub fn opened(&mut self) {
        self.phase = Phase::Open;
    }

    /// The connection came to nothing for the reason `errno`, or the peer has
    /// reset it.
    pub fn failed(&mut self, errno: i64, wire: Wire) {
        if self.over(wire) {
            return;
        }
        // A program that has read to the end only learns that nobody hears it.
        let errno = if wire.ended { EPIPE } else { errno };
        (self.phase, self.error) = (Phase::Over, Some(errno));
    }

    pub fn listen(&mut self) -> Result<(), i64> {
        match self.phase {
            Phase::None if !self.used => {
                *self = Self {
                    phase: Phase::Listening,
                    ..Self::default()
                }
            }
            Phase::Listening => {}
            _ => return Err(-EINVAL),
        }
        Ok(())
    }

    /// `SO_ERROR`, which is 0 without one.
    pub fn take_error(&mut self) -> i64 {
        self.error.take().unwrap_or(0)
    }

    /// What `poll` reports to a program that asks for everything. A listening
    /// socket is the embedding's to answer for.
    pub fn events(&self, wire: Wire) -> u32 {
        if self.phase == Phase::Listening {
            return 0;
        }
        let over = self.over(wire);
        let reads_end = self.reads_shut || wire.ended || over;
        let unconnected = over || self.phase == Phase::None;
        let mut events = 0;
        if reads_end {
            events |= POLLRDHUP;
        }
        if reads_end || wire.ready > 0 {
            events |= POLLIN;
        }
        if unconnected || (self.phase == Phase::Open && (wire.room || self.writes_shut)) {
            events |= POLLOUT;
        }
        if unconnected || (reads_end && self.writes_shut) {
            events |= POLLHUP;
        }
        if self.error.is_some() {
            events |= POLLERR;
        }
        events
    }

    /// What a read of `want` bytes returns, or `None` if it is to take what is
    /// ready, or to wait until something is.
    pub fn read(&mut self, want: usize, wire: Wire) -> Option<i64> {
        if want == 0 {
            return Some(0);
        }
        if self.phase != Phase::Listening && wire.ready > 0 {
            return None;
        }
        // The peer's end comes before what happened after it, which is still to be told.
        if wire.ended && matches!(self.phase, Phase::Open | Phase::Over) {
            return Some(0);
        }
        if let Some(errno) = self.error.take() {
            return Some(-errno);
        }
        match self.phase {
            Phase::Listening => Some(-ENOTCONN),
            Phase::None if !self.reads_shut => Some(-ENOTCONN),
            Phase::Asking | Phase::Open if !self.reads_shut => None,
            _ => Some(0),
        }
    }

    /// What a write of `want` bytes returns, or `None` if it is to send them.
    /// `EPIPE` comes with a signal.
    pub fn write(&mut self, want: usize, wire: Wire) -> Option<i64> {
        if let Some(errno) = self.error.take() {
            return Some(-errno);
        }
        match self.phase {
            // It first waits for the connection, also if none of it can go out then.
            Phase::Asking => None,
            Phase::Open if self.writes_shut || self.over(wire) => Some(-EPIPE),
            Phase::Open => (want == 0).then_some(0),
            Phase::None | Phase::Listening | Phase::Over => Some(-EPIPE),
        }
    }

    /// `shutdown`. Afterwards the peer is to hear that no more follows if this
    /// is `Ok(true)`, and a connection that was only asked for is given up.
    pub fn shutdown(&mut self, how: u64, wire: Wire) -> Result<bool, i64> {
        let (reads, writes) = shutdown_directions(how)?;
        match self.phase {
            Phase::Listening => {
                if reads {
                    (self.phase, self.stuck) = (Phase::None, true);
                }
                return Ok(false);
            }
            Phase::Asking => {
                *self = Self {
                    used: true,
                    error: Some(ECONNRESET),
                    ..Self::default()
                };
                return Ok(false);
            }
            Phase::Open if !self.over(wire) => self.untold = false,
            Phase::None => {
                self.reads_shut |= reads;
                self.writes_shut |= writes;
                return Err(-ENOTCONN);
            }
            Phase::Open | Phase::Over => {
                self.stuck |= self.untold;
                return Err(-ENOTCONN);
            }
        }
        self.reads_shut |= reads;
        self.writes_shut |= writes;
        let tells = writes && !self.finished;
        self.finished |= writes;
        Ok(tells)
    }
}

#[cfg(test)]
mod tests {
    //! A program on a running Linux made the calls of
    //! `tests/linux_connections.txt`, and what came of each is recorded there.
    //! Here the same calls are answered again.

    use super::*;
    use crate::graft_tier0::linux_abi::common::errno::{
        EAGAIN, EALREADY, ECONNREFUSED, EINPROGRESS, EINTR,
    };
    use alloc::{
        collections::BTreeMap,
        format,
        string::{String, ToString},
        vec::Vec,
    };

    const RECORDED: &str = include_str!("../../tests/linux_connections.txt");

    /// Where this answers otherwise on purpose: the sequence, the call and the
    /// answer here. Each row has to be needed.
    const DIFFERENT: &[(&str, &str, &str)] = &[];

    const ERRORS: &[(i64, &str)] = &[
        (EAGAIN, "EAGAIN"),
        (EALREADY, "EALREADY"),
        (ECONNABORTED, "ECONNABORTED"),
        (ECONNREFUSED, "ECONNREFUSED"),
        (ECONNRESET, "ECONNRESET"),
        (EINPROGRESS, "EINPROGRESS"),
        (EINTR, "EINTR"),
        (EINVAL, "EINVAL"),
        (EISCONN, "EISCONN"),
        (ENOTCONN, "ENOTCONN"),
        (EPIPE, "EPIPE"),
    ];

    fn told(answer: i64) -> String {
        let name = ERRORS.iter().find(|error| error.0 == -answer);
        name.map_or_else(|| answer.to_string(), |error| error.1.into())
    }

    /// A socket, with what the far end has done to it.
    #[derive(Clone, Copy, Default)]
    struct Socket {
        is: Connection,
        wire: Wire,
        waits: bool,
        /// The peer has no room for more.
        full: bool,
        /// The far end it asked first.
        goes: char,
    }

    #[derive(Default)]
    struct Sim {
        sockets: BTreeMap<char, Socket>,
        /// How each far end meets those who connect.
        far: BTreeMap<char, String>,
    }

    impl Sim {
        fn step(&mut self, line: &str) -> String {
            let words: Vec<&str> = line.split(' ').collect();
            let (call, name) = (words[0], words[1].chars().next().unwrap());
            let given = words.get(2).copied().unwrap_or_default();
            match call {
                "far" => {
                    self.far.insert(name, given.into());
                    return "0".into();
                }
                "answers" => {
                    // It has room for one, and then does not answer any more.
                    let asks = |one: &&mut Socket| one.is.asks() && one.goes == name;
                    let mut asked = self.sockets.values_mut().filter(asks);
                    let first = asked.next();
                    let now = first.as_ref().map_or("one", |_| "silent");
                    if let Some(first) = first {
                        first.is.opened();
                    }
                    assert!(asked.next().is_none(), "two at once");
                    self.far.insert(name, now.into());
                    return "0".into();
                }
                "tcp" => {
                    let open = Socket {
                        waits: given == "waits",
                        ..Socket::default()
                    };
                    assert!(self.sockets.insert(name, open).is_none());
                    return "0".into();
                }
                "close" => {
                    assert!(self.sockets.remove(&name).is_some());
                    return "0".into();
                }
                _ => {}
            }
            let far = &mut self.far;
            let Socket {
                is,
                wire,
                waits,
                full,
                goes,
            } = self.sockets.get_mut(&name).unwrap();
            // A call that waits is cut by a signal.
            let nothing = if *waits { -EINTR } else { -EAGAIN };
            *full |= call == "fills";
            wire.room = is.phase == Phase::Open && !*full;
            let size = || given.parse::<usize>().unwrap();
            let got = match call {
                "fills" => 0,
                "connect" => loop {
                    match is.connect(*wire, false) {
                        Attempt::Answer(answer) => {
                            if is.phase == Phase::None {
                                *wire = Wire::default();
                            }
                            break answer;
                        }
                        Attempt::GoOn => break if *waits { -EINTR } else { -EALREADY },
                        Attempt::Begin => {}
                    }
                    is.begun();
                    (*wire, *goes) = (Wire::default(), given.chars().next().unwrap());
                    match far[goes].as_str() {
                        "listens" => is.opened(),
                        "one" => {
                            is.opened();
                            far.insert(*goes, "silent".into());
                        }
                        "nobody" => is.failed(ECONNREFUSED, *wire),
                        "silent" => {}
                        other => panic!("{other}"),
                    }
                    if !*waits {
                        break -EINPROGRESS;
                    }
                },
                "listen" => is.listen().err().unwrap_or(0),
                "accept" if is.listens() => nothing,
                "accept" => -EINVAL,
                "shutdown" => is.shutdown(size() as u64, *wire).err().unwrap_or(0),
                "peer" if is.has_peer(*wire) => 0,
                "peer" => -ENOTCONN,
                "error" => -is.take_error(),
                "waiting" if is.listens() => -EINVAL,
                "waiting" => wire.ready as i64,
                "events" => return format!("{:#x}", is.events(*wire)).replace("0x0", "0"),
                "read" => match is.read(size(), *wire) {
                    Some(answer) => answer,
                    None if wire.ready == 0 => nothing,
                    None => {
                        let take = size().min(wire.ready);
                        wire.ready -= take;
                        take as i64
                    }
                },
                "write" => match is.write(size(), *wire) {
                    Some(answer) if answer == -EPIPE => return "EPIPE and a signal".into(),
                    Some(answer) => answer,
                    // It has something to send, and waits if it cannot.
                    None => {
                        assert!(is.asks() || size() > 0);
                        if wire.room { size() as i64 } else { nothing }
                    }
                },
                "says" if is.phase == Phase::Over => -EPIPE,
                "says" if is.hears_no_more() => {
                    is.failed(ECONNRESET, *wire);
                    size() as i64
                }
                "says" => {
                    wire.ready += size();
                    size() as i64
                }
                "ends" => {
                    wire.ended = true;
                    0
                }
                "resets" => {
                    is.failed(ECONNRESET, *wire);
                    0
                }
                other => panic!("{other}"),
            };
            told(got)
        }
    }

    /// A call that has waited is about the connection it waited for, and begins no other one. Linux
    /// 7.0.0-30 was asked with two and with three programs in `connect` on one socket, each time
    /// with the same answers: one is told of a refusal, or that a `shutdown` came between, and the
    /// others get `EPIPE` without a signal. If the peer answers, all of them have the connection.
    #[test]
    fn fos_zqnn7_a_call_that_waited_begins_no_connection() {
        let nothing = Wire::default();
        let open = Wire {
            room: true,
            ..nothing
        };
        let asked = || {
            let mut is = Connection::default();
            assert_eq!(is.connect(nothing, false), Attempt::Begin);
            is.begun();
            is
        };
        let again = |is: &mut Connection, wire: Wire| {
            [(); 3].map(|()| match is.connect(wire, true) {
                Attempt::Answer(answer) => told(answer),
                other => format!("{other:?}"),
            })
        };
        let mut is = asked();
        assert_eq!(again(&mut is, nothing), ["GoOn"; 3]);
        is.failed(ECONNREFUSED, nothing);
        let one = ["ECONNREFUSED", "EPIPE", "EPIPE"];
        assert_eq!(again(&mut is, nothing), one);
        // Only a call that has not waited begins the next one.
        assert_eq!(is.connect(nothing, false), Attempt::Begin);
        for how in [0, 1, 2] {
            let mut is = asked();
            assert_eq!(is.shutdown(how, nothing), Ok(false));
            assert_eq!(again(&mut is, nothing), ["ECONNRESET", "EPIPE", "EPIPE"]);
            assert_eq!(is.take_error(), 0);
        }
        let mut is = asked();
        is.opened();
        assert_eq!(again(&mut is, open), ["0"; 3]);
        assert_eq!(is.connect(open, false), Attempt::Answer(-EISCONN));
        // A write was told of the refusal before the call that waits.
        let mut is = asked();
        is.failed(ECONNREFUSED, nothing);
        assert_eq!(is.write(4, nothing), Some(-ECONNREFUSED));
        assert_eq!(again(&mut is, nothing), ["ECONNABORTED", "EPIPE", "EPIPE"]);
    }

    #[test]
    fn fos_zqnn7_connections_answer_as_linux_does() {
        let (mut lines, mut sequences, mut wrong) = (0, 0, Vec::new());
        let mut needed = Vec::new();
        for sequence in RECORDED.split("\n\n") {
            let mut sim = Sim::default();
            let mut title = "";
            for line in sequence.lines() {
                if let Some(text) = line.strip_prefix('#') {
                    title = text.trim_start();
                    continue;
                }
                let (call, linux) = line.split_once(" = ").expect(line);
                let here = sim.step(call);
                lines += 1;
                let row = DIFFERENT
                    .iter()
                    .position(|row| (row.0, row.1) == (title, call) && row.2 == here);
                if here == linux {
                    continue;
                }
                match row {
                    Some(row) => needed.push(row),
                    None => wrong.push(format!("{title} {call} = {linux}, and here {here}")),
                }
            }
            sequences += usize::from(!sim.far.is_empty() || !sim.sockets.is_empty());
        }
        assert!(
            wrong.is_empty(),
            "{} wrong\n{}",
            wrong.len(),
            wrong.join("\n")
        );
        assert!(
            (0..DIFFERENT.len()).all(|row| needed.contains(&row)),
            "{needed:?}"
        );
        assert!(lines > 1_000 && sequences > 90, "{lines} {sequences}");
    }
}
