//! `GFT.07 G1` (`fos-5del0`: `fos-75pq`, `fos-p3cu`, `fos-kfre`):
//! Clean-room Graft G1 stream socket syscalls (`shutdown` half-close, POSIX
//! network byte order, readiness transitions) and fragmented BusyBox TCP echo
//! & HTTP/1.1 fetch clients over the connected transport (`§14`, `§13`,
//! `Appendix B`, `§32.7` clean-room from published POSIX / RFC 9112).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Published POSIX/Linux `shutdown(2)` how values & `poll(2)` bit flags (`§32.7`).
pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

pub const POLLIN: u16 = 0x0001;
pub const POLLOUT: u16 = 0x0004;
pub const POLLHUP: u16 = 0x0010;
pub const POLLRDHUP: u16 = 0x2000;

/// Published POSIX errno numbers.
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const EINVAL: i32 = 22;
pub const EPIPE: i32 = 32;
pub const ENOTCONN: i32 = 107;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraftSockError {
    OutOfMemory,
    Errno(i32),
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
    pub const AF_INET: u16 = 2;

    pub const fn from_host(ip: [u8; 4], host_port: u16) -> Self {
        Self {
            family: Self::AF_INET,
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
    local_wr_closed: bool,
    local_rd_closed: bool,
    peer_fin_received: bool,
    rx_buf: FallibleVec<u8>,
    rx_offset: usize,
    tx_buf: FallibleVec<u8>,
}

impl GraftStreamSocket {
    pub const fn new(fd: i32) -> Self {
        Self {
            fd,
            connected_peer: None,
            local_wr_closed: false,
            local_rd_closed: false,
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

    pub const fn is_write_closed(&self) -> bool {
        self.local_wr_closed
    }

    pub fn unread_len(&self) -> usize {
        self.rx_buf.len().saturating_sub(self.rx_offset)
    }

    pub fn tx_bytes(&self) -> &[u8] {
        self.tx_buf.as_slice()
    }

    pub fn connect(&mut self, peer: SockAddrIn) -> Result<(), GraftSockError> {
        if peer.family != SockAddrIn::AF_INET || peer.host_port() == 0 {
            return Err(GraftSockError::Errno(EINVAL));
        }
        self.connected_peer = Some(peer);
        Ok(())
    }

    /// Peer delivers a TCP segment chunk into the socket's receive queue.
    pub fn peer_deliver_chunk(
        &mut self,
        chunk: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<(), GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        if self.peer_fin_received {
            return Err(GraftSockError::Errno(EPIPE));
        }
        if self.local_rd_closed {
            return Ok(());
        }
        self.rx_buf
            .try_extend_from_slice(chunk, budget)
            .map_err(|_| GraftSockError::OutOfMemory)
    }

    /// Peer closes its write half (sends TCP FIN) without discarding already-queued bytes!
    pub fn peer_send_fin(&mut self) -> Result<(), GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        self.peer_fin_received = true;
        Ok(())
    }

    /// Local `send(2)`: refuses writes after `SHUT_WR` with `EPIPE`!
    pub fn sys_send(
        &mut self,
        data: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<usize, GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        if self.local_wr_closed {
            return Err(GraftSockError::Errno(EPIPE));
        }
        self.tx_buf
            .try_extend_from_slice(data, budget)
            .map_err(|_| GraftSockError::OutOfMemory)?;
        Ok(data.len())
    }

    /// Local `recv(2)`: drains queued unread bytes FIRST even after `SHUT_WR` or peer FIN,
    /// returning `0` (EOF) ONLY once unread buffer is completely drained and peer sent FIN
    /// (or local `SHUT_RD` was invoked)!
    pub fn sys_recv(&mut self, out: &mut [u8]) -> Result<usize, GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        if self.local_rd_closed {
            return Ok(0);
        }
        let avail = self.unread_len();
        if avail > 0 {
            let n = avail.min(out.len());
            out[..n].copy_from_slice(&self.rx_buf.as_slice()[self.rx_offset..self.rx_offset + n]);
            self.rx_offset += n;
            if self.rx_offset == self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_offset = 0;
            } else if self.rx_offset >= 1024 {
                self.rx_buf
                    .try_remove_range(0..self.rx_offset)
                    .expect("rx_offset is always bounded by rx_buf.len()");
                self.rx_offset = 0;
            }
            return Ok(n);
        }
        if self.peer_fin_received {
            return Ok(0);
        }
        Err(GraftSockError::Errno(EAGAIN))
    }

    /// `fos-75pq`: Local `shutdown(fd, how)` half-close preserving unread bytes on `SHUT_WR`!
    pub fn sys_shutdown(&mut self, how: i32) -> Result<(), GraftSockError> {
        if self.connected_peer.is_none() {
            return Err(GraftSockError::Errno(ENOTCONN));
        }
        match how {
            SHUT_RD => {
                self.local_rd_closed = true;
                Ok(())
            }
            SHUT_WR => {
                self.local_wr_closed = true;
                Ok(())
            }
            SHUT_RDWR => {
                self.local_rd_closed = true;
                self.local_wr_closed = true;
                Ok(())
            }
            _ => Err(GraftSockError::Errno(EINVAL)),
        }
    }

    /// `fos-75pq`: POSIX/Linux `poll(2)` readiness bitmask across half-close & EOF transitions!
    pub fn poll_readiness(&self) -> u16 {
        let mut mask = 0u16;
        if self.unread_len() > 0 || self.peer_fin_received || self.local_rd_closed {
            mask |= POLLIN;
        }
        if self.peer_fin_received {
            mask |= POLLRDHUP;
        }
        if !self.local_wr_closed && self.connected_peer.is_some() {
            mask |= POLLOUT;
        }
        if (self.local_wr_closed && self.peer_fin_received)
            || (self.local_rd_closed && self.local_wr_closed)
        {
            mask |= POLLHUP;
        }
        mask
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

/// `fos-p3cu`: BusyBox TCP echo client driving fragmented peer segments over `GraftStreamSocket`!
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

/// `fos-p3cu`: BusyBox HTTP/1.1 fetch client reassembling arbitrarily fragmented TCP response
/// chunks over `GraftStreamSocket`, verifying status line + `Content-Length` + complete body!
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
        || status_line
            .iter()
            .any(|&b| matches!(b, b'\r' | b'\n' | 0))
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
        if name.is_empty()
            || name
                .iter()
                .any(|&b| b <= b' ' || b >= 0x7f)
        {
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
