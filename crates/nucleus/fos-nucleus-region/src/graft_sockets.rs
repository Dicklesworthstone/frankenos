//! GFT.07 simulated peers for the Graft TCP contract and fragmented
//! echo and HTTP fixtures. Use the same Linux socket state machine as
//! the guest. Actual BusyBox clients run in the signed QEMU lane.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

use crate::graft_tier0::linux_abi::common::{af::AF_INET, errno::EISCONN};
pub use crate::graft_tier0::linux_abi::common::{
    errno::{EAGAIN, EINVAL, ENOTCONN, EPIPE},
    poll::{POLLHUP, POLLIN, POLLOUT, POLLRDHUP},
    shutdown::{SHUT_RD, SHUT_RDWR, SHUT_WR},
};
use crate::graft_tier0::stream_calls::{Connection, Wire};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraftSockError {
    OutOfMemory,
    Errno(i64),
    HttpMalformed,
    HttpTruncated,
    EchoMismatch,
    InvariantViolation(&'static str),
}

/// POSIX `sockaddr_in` big-endian network-byte-order wire representation (`fos-75pq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockAddrIn {
    pub family: u16,
    pub port_be: [u8; 2],
    pub addr_be: [u8; 4],
}

impl SockAddrIn {
    pub const fn from_host(ip: [u8; 4], host_port: u16) -> Self {
        Self {
            family: AF_INET,
            port_be: host_port.to_be_bytes(),
            addr_be: ip,
        }
    }

    pub const fn host_port(&self) -> u16 {
        u16::from_be_bytes(self.port_be)
    }

    pub const fn ipv4_u32_be(&self) -> u32 {
        u32::from_be_bytes(self.addr_be)
    }
}

/// Connected full-duplex stream socket supporting POSIX half-close & readiness (`fos-75pq`).
pub struct GraftStreamSocket {
    fd: i32,
    connected_peer: Option<SockAddrIn>,
    connection: Connection,
    peer_fin_received: bool,
    rx_buf: FallibleVec<u8>,
    rx_offset: usize,
    tx_buf: FallibleVec<u8>,
}

impl GraftStreamSocket {
    pub fn new(fd: i32) -> Self {
        Self {
            fd,
            connected_peer: None,
            connection: Connection::default(),
            peer_fin_received: false,
            rx_buf: FallibleVec::new(),
            rx_offset: 0,
            tx_buf: FallibleVec::new(),
        }
    }

    pub const fn fd(&self) -> i32 {
        self.fd
    }

    pub const fn peer(&self) -> Option<SockAddrIn> {
        self.connected_peer
    }

    pub fn is_write_closed(&self) -> bool {
        self.connection.writes_no_more()
    }

    pub fn unread_len(&self) -> usize {
        self.rx_buf.len().saturating_sub(self.rx_offset)
    }

    pub fn tx_bytes(&self) -> &[u8] {
        self.tx_buf.as_slice()
    }

    /// The scripted transport has no send-side backpressure. The real
    /// transport supplies its own room, queued bytes and peer FIN.
    fn wire(&self) -> Wire {
        Wire {
            ready: self.unread_len(),
            ended: self.peer_fin_received,
            room: true,
        }
    }

    pub fn connect(&mut self, peer: SockAddrIn) -> Result<(), GraftSockError> {
        if peer.family != AF_INET || peer.host_port() == 0 {
            return Err(GraftSockError::Errno(EINVAL));
        }
        if self.connected_peer.is_some() {
            return Err(GraftSockError::Errno(EISCONN));
        }
        self.connection.opened();
        self.connected_peer = Some(peer);
        Ok(())
    }

    pub fn peer_deliver_chunk(
        &mut self,
        chunk: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<(), GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        if self.peer_fin_received || self.connection.hears_no_more() {
            return Err(GraftSockError::Errno(EPIPE));
        }
        self.rx_buf
            .try_extend_from_slice(chunk, budget)
            .map_err(|_| GraftSockError::OutOfMemory)
    }

    pub fn peer_send_fin(&mut self) -> Result<(), GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        self.peer_fin_received = true;
        Ok(())
    }

    pub fn sys_send(
        &mut self,
        data: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<usize, GraftSockError> {
        if let Some(result) = self.connection.write(data.len(), self.wire()) {
            return usize::try_from(result).map_err(|_| GraftSockError::Errno(-result));
        }
        self.tx_buf
            .try_extend_from_slice(data, budget)
            .map_err(|_| GraftSockError::OutOfMemory)?;
        Ok(data.len())
    }

    /// A read drains queued bytes even if this end has stopped reading.
    pub fn sys_recv(&mut self, out: &mut [u8]) -> Result<usize, GraftSockError> {
        if let Some(result) = self.connection.read(out.len(), self.wire()) {
            return usize::try_from(result).map_err(|_| GraftSockError::Errno(-result));
        }
        let n = self.unread_len().min(out.len());
        if n == 0 {
            return Err(GraftSockError::Errno(EAGAIN));
        }
        out[..n].copy_from_slice(&self.rx_buf.as_slice()[self.rx_offset..self.rx_offset + n]);
        self.rx_offset += n;
        if self.rx_offset == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_offset = 0;
        } else if self.rx_offset >= 1024 {
            self.rx_buf
                .try_remove_range(0..self.rx_offset)
                .expect("only bytes just drained are removed");
            self.rx_offset = 0;
        }
        Ok(n)
    }

    pub fn sys_shutdown(&mut self, how: i32) -> Result<(), GraftSockError> {
        self.connection
            .shutdown(how as u64, self.wire())
            .map(|_| ())
            .map_err(|errno| GraftSockError::Errno(-errno))
    }

    pub fn poll_readiness(&self) -> u32 {
        self.connection.events(self.wire())
    }

    pub fn verify_invariants(&self) -> Result<(), GraftSockError> {
        if self.rx_offset > self.rx_buf.len() {
            return Err(GraftSockError::InvariantViolation(
                "socket rx_offset exceeded rx_buf len",
            ));
        }
        Ok(())
    }
}

/// A simulated echo exchange. Collect the reply in short reads.
pub fn run_busybox_tcp_echo(
    peer: SockAddrIn,
    payload: &[u8],
    echo_fragments: &[&[u8]],
    budget: &mut AllocBudget,
) -> Result<(FallibleVec<u8>, i32), GraftSockError> {
    let mut sock = GraftStreamSocket::new(3);
    sock.connect(peer)?;
    sock.sys_send(payload, budget)?;
    sock.sys_shutdown(SHUT_WR)?;
    for frag in echo_fragments {
        sock.peer_deliver_chunk(frag, budget)?;
    }
    sock.peer_send_fin()?;
    let mut received = FallibleVec::new();
    let mut chunk = [0u8; 7]; // Intentionally odd small read buffer to stress reassembly!
    loop {
        let n = sock.sys_recv(&mut chunk)?;
        if n == 0 {
            break;
        }
        received
            .try_extend_from_slice(&chunk[..n], budget)
            .map_err(|_| GraftSockError::OutOfMemory)?;
    }
    sock.verify_invariants()?;
    if received.as_slice() != payload {
        return Err(GraftSockError::EchoMismatch);
    }
    Ok((received, 0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpFetchOutcome {
    pub status_code: u16,
    pub content_length: usize,
    pub body_len: usize,
    pub exit_status: i32,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(acc)
}

fn trim_http_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Parse a fragmented HTTP fixture over a simulated TCP connection.
pub fn run_busybox_http_fetch(
    peer: SockAddrIn,
    request_line: &[u8],
    response_fragments: &[&[u8]],
    budget: &mut AllocBudget,
) -> Result<(HttpFetchOutcome, FallibleVec<u8>), GraftSockError> {
    let mut sock = GraftStreamSocket::new(4);
    sock.connect(peer)?;
    sock.sys_send(request_line, budget)?;
    sock.sys_shutdown(SHUT_WR)?;
    for frag in response_fragments {
        sock.peer_deliver_chunk(frag, budget)?;
    }
    sock.peer_send_fin()?;
    let mut raw = FallibleVec::new();
    let mut buf = [0u8; 5]; // Small prime-sized read chunk to exercise streaming reassembly!
    loop {
        let n = sock.sys_recv(&mut buf)?;
        if n == 0 {
            break;
        }
        raw.try_extend_from_slice(&buf[..n], budget)
            .map_err(|_| GraftSockError::OutOfMemory)?;
    }
    sock.verify_invariants()?;
    let data = raw.as_slice();
    let hdr_end = find_subslice(data, b"\r\n\r\n").ok_or(GraftSockError::HttpMalformed)?;
    let headers = &data[..hdr_end];
    let body_slice = &data[hdr_end + 4..];

    // Parse HTTP/1.x status line strictly ("HTTP/1.1 200 OK")
    let status_end = find_subslice(headers, b"\r\n").ok_or(GraftSockError::HttpMalformed)?;
    let status_line = &headers[..status_end];
    if status_line.len() < 12
        || status_line.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0))
        || !status_line.starts_with(b"HTTP/1.")
        || !matches!(status_line[7], b'0' | b'1')
        || status_line[8] != b' '
        || (status_line.len() > 12 && status_line[12] != b' ')
    {
        return Err(GraftSockError::HttpMalformed);
    }
    let status_val = parse_ascii_usize(&status_line[9..12]).ok_or(GraftSockError::HttpMalformed)?;
    let status_code = u16::try_from(status_val).map_err(|_| GraftSockError::HttpMalformed)?;
    if !(100..=599).contains(&status_code) {
        return Err(GraftSockError::HttpMalformed);
    }

    // Parse header lines strictly per RFC 9112:
    // - case-insensitive header names
    // - reject whitespace in header field names (e.g. `Content-Length :`)
    // - reject bare CR/LF/NUL inside header lines (anti-smuggling)
    // - reject duplicate Content-Length and any Transfer-Encoding (anti-smuggling)
    let mut content_length: Option<usize> = None;
    let mut rest = &headers[status_end + 2..];
    while !rest.is_empty() {
        let (line, next) = match find_subslice(rest, b"\r\n") {
            Some(pos) => (&rest[..pos], &rest[pos + 2..]),
            None => (rest, &[][..]),
        };
        if line.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(GraftSockError::HttpMalformed);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(GraftSockError::HttpMalformed)?;
        let name = &line[..colon];
        if name.is_empty() || name.iter().any(|&b| b <= b' ' || b >= 0x7f) {
            return Err(GraftSockError::HttpMalformed);
        }
        let val = trim_http_ows(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(GraftSockError::HttpMalformed);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(GraftSockError::HttpMalformed);
            }
            content_length = Some(parse_ascii_usize(val).ok_or(GraftSockError::HttpMalformed)?);
        }
        rest = next;
    }
    let content_length = content_length.ok_or(GraftSockError::HttpMalformed)?;

    if body_slice.len() < content_length {
        return Err(GraftSockError::HttpTruncated);
    }
    let mut body = FallibleVec::new();
    body.try_extend_from_slice(&body_slice[..content_length], budget)
        .map_err(|_| GraftSockError::OutOfMemory)?;
    let exit_status = if status_code == 200 { 0 } else { 1 };
    Ok((
        HttpFetchOutcome {
            status_code,
            content_length,
            body_len: body.len(),
            exit_status,
        },
        body,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graft_tier0::{
        socket_pairs::{StreamEnd, Write},
        stream_calls::local,
    };

    /// The three independent observations on a Linux TCP connection were
    /// the bytes queued before shutdown, the error on a later write, and
    /// readiness before and after both FINs. POLLOUT can report an error.
    #[test]
    fn fos_75pq_the_write_fails_immediately_while_poll_stays_writable() {
        let alloc = &mut AllocBudget::unlimited();
        let mut socket = GraftStreamSocket::new(3);
        socket
            .connect(SockAddrIn::from_host([127, 0, 0, 1], 8080))
            .unwrap();
        socket.peer_deliver_chunk(b"abc", alloc).unwrap();
        assert_eq!(socket.poll_readiness(), POLLIN | POLLOUT);
        socket.sys_shutdown(SHUT_WR).unwrap();
        assert_eq!(
            socket.sys_send(b"x", alloc),
            Err(GraftSockError::Errno(EPIPE))
        );
        assert!(socket.tx_bytes().is_empty());
        assert_eq!(socket.poll_readiness(), POLLIN | POLLOUT);
        let mut buf = [0; 8];
        assert_eq!(socket.sys_recv(&mut buf), Ok(3));
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(socket.poll_readiness(), POLLOUT);
        assert_eq!(
            socket.sys_recv(&mut buf),
            Err(GraftSockError::Errno(EAGAIN))
        );
        socket.peer_send_fin().unwrap();
        assert_eq!(
            socket.poll_readiness(),
            POLLIN | POLLOUT | POLLRDHUP | POLLHUP
        );
        assert_eq!(socket.sys_recv(&mut buf), Ok(0));
    }

    #[test]
    fn fos_75pq_shutdown_read_preserves_order_across_short_reads() {
        for how in [SHUT_RD, SHUT_RDWR] {
            let alloc = &mut AllocBudget::unlimited();
            let mut s = GraftStreamSocket::new(3);
            s.connect(SockAddrIn::from_host([127, 0, 0, 1], 8080))
                .unwrap();
            s.peer_deliver_chunk(b"ab", alloc).unwrap();
            s.peer_deliver_chunk(b"cd", alloc).unwrap();
            s.sys_shutdown(how).unwrap();
            let mut buf = [0; 5];
            assert_eq!(s.sys_recv(&mut buf[..1]), Ok(1));
            assert_eq!(s.sys_recv(&mut buf[1..]), Ok(3));
            assert_eq!(buf, *b"abcd\0");
            assert_eq!(s.sys_recv(&mut buf), Ok(0));
            let (hup, sent) = if how == SHUT_RD {
                (0, Ok(1))
            } else {
                (POLLHUP, Err(GraftSockError::Errno(EPIPE)))
            };
            assert_eq!(s.poll_readiness(), POLLIN | POLLOUT | POLLRDHUP | hup);
            assert_eq!(s.sys_send(b"!", alloc), sent);
        }
    }

    #[test]
    fn fos_75pq_streams_take_only_the_int_part_of_how() {
        let wire = Wire {
            ready: 3,
            ended: false,
            room: true,
        };
        for high in [0, 1 << 32, 0xffaa_9900_0000_0000] {
            let invalid = high | 0x8000_0000;
            let write = high | SHUT_WR as u64;
            let mut conn = Connection::accepted();
            assert_eq!(conn.shutdown(invalid, wire), Err(-EINVAL));
            assert_eq!(conn.write(1, wire), None);
            assert_eq!(conn.shutdown(write, wire), Ok(true));
            assert_eq!(conn.shutdown(write, wire), Ok(false));
            assert_eq!(conn.write(1, wire), Some(-EPIPE));
            assert_eq!(conn.read(1, wire), None);
            let mut pending = local::Socket::default();
            pending.shutdown(write).unwrap();
            let (mut joined, _) = pending.connection().unwrap();
            assert_eq!(joined.write(1), Write::Answer(-EPIPE));
            for mut caller in [StreamEnd::unix(), StreamEnd::loopback()] {
                assert_eq!(caller.shutdown(invalid).unwrap_err(), -EINVAL);
                assert_eq!(caller.write(1), Write::Send);
                caller.shutdown(write).unwrap();
                assert_eq!(caller.write(1), Write::Answer(-EPIPE));
                assert_eq!(caller.read(1, 3), None);
                assert_eq!(caller.read(1, 0), None);
            }
        }
    }
}
