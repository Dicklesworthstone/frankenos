//! `NET.03 G1` (`fos-owhsz`: `fos-8g0g`, `fos-j6mu`, `fos-kvub`, `fos-ztb4`, `fos-1pj3`):
//! Native Socket Objects, Destination Allowlists, Caller-Owned DMA Pin Retention
//! Across Region Close, Loopback & Native Peer Exchange, and Single-Terminal
//! Cancellation-vs-Arrival Racing (`§13.7–§13.9`, `DEC-14`, `FOS-INV-02`,
//! `FOS-INV-04`, `FOS-INV-07`, `FOS-INV-10`, `FOS-INV-19`, `FOS-INV-24`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub const SOCK_RIGHT_SEND: u32 = 1 << 0;
pub const SOCK_RIGHT_RECV: u32 = 1 << 1;

pub const SOCK_QUEUE_CAP: usize = 32;
pub const MAX_ALLOWED_PEERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketError {
    OutOfMemory,
    InvalidRegion,
    InvalidSocket,
    InvalidDma,
    InvalidWaiter,
    MissingSocketRight,
    DestinationNotAuthorized,
    RegionClosing,
    AlreadyCompleted,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketAddr {
    pub ip: [u8; 4],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Datagram,
    StreamLoopback { peer_socket: u64 },
    StreamNativePeer { remote: SocketAddr },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionNetLifecycle {
    Open,
    /// Region requested close while DMA pins remain live (`fos-j6mu`)!
    DrainingDmaPinned,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketRegionAccount {
    pub region_id: u64,
    pub lifecycle: RegionNetLifecycle,
    pub pinned_dma_count: u32,
    pub pinned_dma_bytes: u64,
    pub settled_tx_bytes: u64,
    pub settled_rx_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeSocket {
    pub socket_id: u64,
    pub owner_region: u64,
    pub kind: SocketKind,
    pub rights: u32,
    pub allowed_count: usize,
    pub allowed_peers: [SocketAddr; MAX_ALLOWED_PEERS],
    pub rx_len: usize,
    pub rx_buf: [u8; SOCK_QUEUE_CAP],
    pub closed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSendPin {
    pub dma_id: u64,
    pub socket_id: u64,
    pub owner_region: u64,
    pub byte_len: u64,
    pub retired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitTerminal {
    Waiting,
    AcceptedBytes(usize),
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketWaiter {
    pub waiter_id: u64,
    pub socket_id: u64,
    pub terminal: WaitTerminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedPacket {
    pub dst: SocketAddr,
    pub len: usize,
    pub data: [u8; SOCK_QUEUE_CAP],
}

/// Independent network observer verifying zero unauthorized packets escape (`fos-8g0g`, `fos-kvub`).
pub struct PeerObserver {
    packets: FallibleVec<ObservedPacket>,
}

impl PeerObserver {
    pub const fn new() -> Self {
        Self {
            packets: FallibleVec::new(),
        }
    }

    pub fn packets(&self) -> &[ObservedPacket] {
        self.packets.as_slice()
    }

    fn record(
        &mut self,
        dst: SocketAddr,
        bytes: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<(), SocketError> {
        let n = bytes.len().min(SOCK_QUEUE_CAP);
        let mut data = [0u8; SOCK_QUEUE_CAP];
        data[..n].copy_from_slice(&bytes[..n]);
        self.packets
            .try_push(ObservedPacket { dst, len: n, data }, budget)
            .map_err(|_| SocketError::OutOfMemory)
    }
}

impl Default for PeerObserver {
    fn default() -> Self {
        Self::new()
    }
}

/// `NET.03 G1` Native Socket Runtime (`FOS-INV-02`, `FOS-INV-04`, `FOS-INV-07`, `FOS-INV-10`, `FOS-INV-24`).
pub struct SocketRuntime {
    regions: FallibleVec<SocketRegionAccount>,
    sockets: FallibleVec<NativeSocket>,
    dma_pins: FallibleVec<DmaSendPin>,
    waiters: FallibleVec<SocketWaiter>,
    next_socket_id: u64,
    next_dma_id: u64,
    next_waiter_id: u64,
}

impl SocketRuntime {
    pub const fn new() -> Self {
        Self {
            regions: FallibleVec::new(),
            sockets: FallibleVec::new(),
            dma_pins: FallibleVec::new(),
            waiters: FallibleVec::new(),
            next_socket_id: 1,
            next_dma_id: 1,
            next_waiter_id: 1,
        }
    }

    pub fn register_region(
        &mut self,
        region_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), SocketError> {
        if self
            .regions
            .as_slice()
            .iter()
            .any(|r| r.region_id == region_id)
        {
            return Err(SocketError::InvalidRegion);
        }
        self.regions
            .try_push(
                SocketRegionAccount {
                    region_id,
                    lifecycle: RegionNetLifecycle::Open,
                    pinned_dma_count: 0,
                    pinned_dma_bytes: 0,
                    settled_tx_bytes: 0,
                    settled_rx_bytes: 0,
                },
                budget,
            )
            .map_err(|_| SocketError::OutOfMemory)
    }

    pub fn region(&self, region_id: u64) -> Result<SocketRegionAccount, SocketError> {
        self.regions
            .as_slice()
            .iter()
            .find(|r| r.region_id == region_id)
            .copied()
            .ok_or(SocketError::InvalidRegion)
    }

    fn region_pos(&self, region_id: u64) -> Result<usize, SocketError> {
        self.regions
            .as_slice()
            .iter()
            .position(|r| r.region_id == region_id)
            .ok_or(SocketError::InvalidRegion)
    }

    fn socket_pos(&self, socket_id: u64) -> Result<usize, SocketError> {
        self.sockets
            .as_slice()
            .iter()
            .position(|s| s.socket_id == socket_id && !s.closed)
            .ok_or(SocketError::InvalidSocket)
    }

    pub fn create_socket(
        &mut self,
        owner_region: u64,
        kind: SocketKind,
        rights: u32,
        allowed: &[SocketAddr],
        budget: &mut AllocBudget,
    ) -> Result<u64, SocketError> {
        if matches!(kind, SocketKind::StreamLoopback { .. }) {
            return Err(SocketError::InvalidSocket);
        }
        self.create_socket_inner(owner_region, kind, rights, allowed, budget)
    }

    fn create_socket_inner(
        &mut self,
        owner_region: u64,
        kind: SocketKind,
        rights: u32,
        allowed: &[SocketAddr],
        budget: &mut AllocBudget,
    ) -> Result<u64, SocketError> {
        let reg = self.region(owner_region)?;
        if reg.lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        if allowed.len() > MAX_ALLOWED_PEERS {
            return Err(SocketError::InvalidSocket);
        }
        let mut peers = [SocketAddr {
            ip: [0; 4],
            port: 0,
        }; MAX_ALLOWED_PEERS];
        peers[..allowed.len()].copy_from_slice(allowed);
        let sid = self.next_socket_id;
        let next_sid = sid.checked_add(1).ok_or(SocketError::InvalidSocket)?;
        self.sockets
            .try_push(
                NativeSocket {
                    socket_id: sid,
                    owner_region,
                    kind,
                    rights,
                    allowed_count: allowed.len(),
                    allowed_peers: peers,
                    rx_len: 0,
                    rx_buf: [0u8; SOCK_QUEUE_CAP],
                    closed: false,
                },
                budget,
            )
            .map_err(|_| SocketError::OutOfMemory)?;
        self.next_socket_id = next_sid;
        Ok(sid)
    }

    /// Create a connected loopback socket pair `(sock_a, sock_b)` (`fos-kvub`)!
    pub fn create_loopback_pair(
        &mut self,
        region_a: u64,
        region_b: u64,
        budget: &mut AllocBudget,
    ) -> Result<(u64, u64), SocketError> {
        let id_a = self.next_socket_id;
        let id_b = id_a.checked_add(1).ok_or(SocketError::InvalidSocket)?;
        let a = self.create_socket_inner(
            region_a,
            SocketKind::StreamLoopback { peer_socket: id_b },
            SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
            &[],
            budget,
        )?;
        let b = match self.create_socket_inner(
            region_b,
            SocketKind::StreamLoopback { peer_socket: id_a },
            SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
            &[],
            budget,
        ) {
            Ok(id) => id,
            Err(e) => {
                if let Ok(pa) = self.socket_pos(a)
                    && let Some(sa) = self.sockets.get_mut(pa)
                {
                    sa.closed = true;
                }
                return Err(e);
            }
        };
        Ok((a, b))
    }

    /// `fos-8g0g`: Send an unconnected datagram to `dst` — REFUSED BEFORE ANY PACKET REACHES `observer`
    /// unless `dst` is explicitly listed in the socket's capability allowlist!
    pub fn send_datagram_to(
        &mut self,
        socket_id: u64,
        dst: SocketAddr,
        payload: &[u8],
        observer: &mut PeerObserver,
        budget: &mut AllocBudget,
    ) -> Result<usize, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let s = self.sockets.as_slice()[spos];
        if (s.rights & SOCK_RIGHT_SEND) == 0 {
            return Err(SocketError::MissingSocketRight);
        }
        let rpos = self.region_pos(s.owner_region)?;
        if self.regions.as_slice()[rpos].lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        let allowed = s.allowed_peers[..s.allowed_count].contains(&dst);
        if !allowed {
            return Err(SocketError::DestinationNotAuthorized);
        }
        observer.record(dst, payload, budget)?;
        let sent = payload.len().min(SOCK_QUEUE_CAP);
        if let Some(rm) = self.regions.get_mut(rpos) {
            rm.settled_tx_bytes = rm.settled_tx_bytes.saturating_add(sent as u64);
        }
        Ok(sent)
    }

    /// `fos-j6mu`: Begin a caller-owned pinned DMA send on `socket_id`, retaining pin & byte charge
    /// under supervision until `retire_dma_transfer` confirms trusted retirement!
    pub fn begin_pinned_dma_send(
        &mut self,
        socket_id: u64,
        byte_len: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let s = self.sockets.as_slice()[spos];
        if (s.rights & SOCK_RIGHT_SEND) == 0 {
            return Err(SocketError::MissingSocketRight);
        }
        let rpos = self.region_pos(s.owner_region)?;
        let reg = self.regions.as_slice()[rpos];
        if reg.lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        let next_count = reg
            .pinned_dma_count
            .checked_add(1)
            .ok_or(SocketError::InvalidDma)?;
        let next_bytes = reg
            .pinned_dma_bytes
            .checked_add(byte_len)
            .ok_or(SocketError::InvalidDma)?;
        let did = self.next_dma_id;
        let next_did = did.checked_add(1).ok_or(SocketError::InvalidDma)?;
        self.dma_pins
            .try_push(
                DmaSendPin {
                    dma_id: did,
                    socket_id,
                    owner_region: s.owner_region,
                    byte_len,
                    retired: false,
                },
                budget,
            )
            .map_err(|_| SocketError::OutOfMemory)?;
        if let Some(rm) = self.regions.get_mut(rpos) {
            rm.pinned_dma_count = next_count;
            rm.pinned_dma_bytes = next_bytes;
        }
        self.next_dma_id = next_did;
        Ok(did)
    }

    /// `fos-j6mu`: Request closing `region_id`:
    /// - If `pinned_dma_count > 0`, transitions to `DrainingDmaPinned` and RETAINS all DMA pins
    ///   and charges under supervision!
    /// - Otherwise transitions cleanly to `Closed`!
    pub fn close_region(&mut self, region_id: u64) -> Result<RegionNetLifecycle, SocketError> {
        let rpos = self.region_pos(region_id)?;
        // Close region sockets for new submissions and cancel any pending reader waiters on them,
        // while preserving caller-owned DMA pins until trusted retirement!
        for i in 0..self.sockets.len() {
            if self.sockets.as_slice()[i].owner_region == region_id {
                let sid = self.sockets.as_slice()[i].socket_id;
                if let Some(sm) = self.sockets.get_mut(i) {
                    sm.closed = true;
                }
                for wi in 0..self.waiters.len() {
                    let w = self.waiters.as_slice()[wi];
                    if w.socket_id == sid
                        && w.terminal == WaitTerminal::Waiting
                        && let Some(wm) = self.waiters.get_mut(wi)
                    {
                        wm.terminal = WaitTerminal::Cancelled;
                    }
                }
            }
        }
        let has_pins = self.regions.as_slice()[rpos].pinned_dma_count > 0;
        let next = if has_pins {
            RegionNetLifecycle::DrainingDmaPinned
        } else {
            RegionNetLifecycle::Closed
        };
        if let Some(rm) = self.regions.get_mut(rpos) {
            rm.lifecycle = next;
        }
        Ok(next)
    }

    /// `fos-j6mu`: Trusted hardware retirement of `dma_id` — releases the pin & byte charge,
    /// settling TX bytes and transitioning a `DrainingDmaPinned` region to `Closed` once pins hit 0!
    pub fn retire_dma_transfer(&mut self, dma_id: u64) -> Result<RegionNetLifecycle, SocketError> {
        let dpos = self
            .dma_pins
            .as_slice()
            .iter()
            .position(|d| d.dma_id == dma_id && !d.retired)
            .ok_or(SocketError::InvalidDma)?;
        let pin = self.dma_pins.as_slice()[dpos];
        if let Some(dm) = self.dma_pins.get_mut(dpos) {
            dm.retired = true;
        }
        let rpos = self.region_pos(pin.owner_region)?;
        let mut final_state = self.regions.as_slice()[rpos].lifecycle;
        if let Some(rm) = self.regions.get_mut(rpos) {
            rm.pinned_dma_count = rm.pinned_dma_count.saturating_sub(1);
            rm.pinned_dma_bytes = rm.pinned_dma_bytes.saturating_sub(pin.byte_len);
            rm.settled_tx_bytes = rm.settled_tx_bytes.saturating_add(pin.byte_len);
            if rm.lifecycle == RegionNetLifecycle::DrainingDmaPinned && rm.pinned_dma_count == 0 {
                rm.lifecycle = RegionNetLifecycle::Closed;
            }
            final_state = rm.lifecycle;
        }
        Ok(final_state)
    }

    /// `fos-kvub`: Send queued binary data over loopback OR native peer path, returning exact
    /// accepted (possibly partial!) byte count and settling TX charges!
    pub fn send_stream(
        &mut self,
        socket_id: u64,
        data: &[u8],
        observer: &mut PeerObserver,
        budget: &mut AllocBudget,
    ) -> Result<usize, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let s = self.sockets.as_slice()[spos];
        if (s.rights & SOCK_RIGHT_SEND) == 0 {
            return Err(SocketError::MissingSocketRight);
        }
        let rpos = self.region_pos(s.owner_region)?;
        if self.regions.as_slice()[rpos].lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        match s.kind {
            SocketKind::StreamLoopback { peer_socket } => {
                let ppos = self.socket_pos(peer_socket)?;
                let peer = self.sockets.as_slice()[ppos];
                if !matches!(
                    peer.kind,
                    SocketKind::StreamLoopback { peer_socket: back } if back == socket_id
                ) {
                    return Err(SocketError::InvalidSocket);
                }
                let cur = peer.rx_len;
                let avail = SOCK_QUEUE_CAP.saturating_sub(cur);
                let n = data.len().min(avail);
                if let Some(pm) = self.sockets.get_mut(ppos) {
                    pm.rx_buf[cur..cur + n].copy_from_slice(&data[..n]);
                    pm.rx_len += n;
                }
                if let Some(rm) = self.regions.get_mut(rpos) {
                    rm.settled_tx_bytes = rm.settled_tx_bytes.saturating_add(n as u64);
                }
                if n > 0 {
                    self.resolve_waiting_reader(peer_socket, n);
                }
                Ok(n)
            }
            SocketKind::StreamNativePeer { remote } => {
                let n = data.len().min(SOCK_QUEUE_CAP);
                observer.record(remote, &data[..n], budget)?;
                if let Some(rm) = self.regions.get_mut(rpos) {
                    rm.settled_tx_bytes = rm.settled_tx_bytes.saturating_add(n as u64);
                }
                Ok(n)
            }
            SocketKind::Datagram => Err(SocketError::InvalidSocket),
        }
    }

    /// `fos-kvub` + `fos-ztb4`: Deliver incoming bytes from a native network peer into `socket_id`,
    /// waking any waiting reader once with exact accepted count!
    pub fn deliver_native_rx(&mut self, socket_id: u64, data: &[u8]) -> Result<usize, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let cur = self.sockets.as_slice()[spos].rx_len;
        let avail = SOCK_QUEUE_CAP.saturating_sub(cur);
        let n = data.len().min(avail);
        if let Some(sm) = self.sockets.get_mut(spos) {
            sm.rx_buf[cur..cur + n].copy_from_slice(&data[..n]);
            sm.rx_len += n;
        }
        if n > 0 {
            self.resolve_waiting_reader(socket_id, n);
        }
        Ok(n)
    }

    /// `fos-kvub`: Receive queued bytes from `socket_id` (supporting partial reads) and settle RX charge!
    pub fn recv_stream(&mut self, socket_id: u64, out: &mut [u8]) -> Result<usize, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let s = self.sockets.as_slice()[spos];
        if (s.rights & SOCK_RIGHT_RECV) == 0 {
            return Err(SocketError::MissingSocketRight);
        }
        let rpos = self.region_pos(s.owner_region)?;
        if self.regions.as_slice()[rpos].lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        let n = out.len().min(s.rx_len);
        out[..n].copy_from_slice(&s.rx_buf[..n]);
        if let Some(sm) = self.sockets.get_mut(spos) {
            for i in 0..(s.rx_len - n) {
                sm.rx_buf[i] = sm.rx_buf[i + n];
            }
            sm.rx_len -= n;
        }
        if let Some(rm) = self.regions.get_mut(rpos) {
            rm.settled_rx_bytes = rm.settled_rx_bytes.saturating_add(n as u64);
        }
        Ok(n)
    }

    /// `fos-ztb4`: Register a single-shot reader waiter on `socket_id`!
    pub fn register_recv_waiter(
        &mut self,
        socket_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, SocketError> {
        let spos = self.socket_pos(socket_id)?;
        let s = self.sockets.as_slice()[spos];
        if (s.rights & SOCK_RIGHT_RECV) == 0 {
            return Err(SocketError::MissingSocketRight);
        }
        let rpos = self.region_pos(s.owner_region)?;
        if self.regions.as_slice()[rpos].lifecycle != RegionNetLifecycle::Open {
            return Err(SocketError::RegionClosing);
        }
        let wid = self.next_waiter_id;
        let next_wid = wid.checked_add(1).ok_or(SocketError::InvalidWaiter)?;
        self.waiters
            .try_push(
                SocketWaiter {
                    waiter_id: wid,
                    socket_id,
                    terminal: WaitTerminal::Waiting,
                },
                budget,
            )
            .map_err(|_| SocketError::OutOfMemory)?;
        self.next_waiter_id = next_wid;
        Ok(wid)
    }

    fn resolve_waiting_reader(&mut self, socket_id: u64, accepted_bytes: usize) {
        for i in 0..self.waiters.len() {
            let w = self.waiters.as_slice()[i];
            if w.socket_id == socket_id && w.terminal == WaitTerminal::Waiting {
                if let Some(wm) = self.waiters.get_mut(i) {
                    wm.terminal = WaitTerminal::AcceptedBytes(accepted_bytes);
                }
                break;
            }
        }
    }

    /// `fos-ztb4`: Race cancellation against data arrival on `waiter_id`:
    /// - If STILL `Waiting`: resolves to `Cancelled` cleanly!
    /// - If data ALREADY arrived (`AcceptedBytes(n)`): preserves `AcceptedBytes(n)` WITHOUT
    ///   overwriting or losing the accepted byte count!
    pub fn cancel_waiter(&mut self, waiter_id: u64) -> Result<WaitTerminal, SocketError> {
        let wpos = self
            .waiters
            .as_slice()
            .iter()
            .position(|w| w.waiter_id == waiter_id)
            .ok_or(SocketError::InvalidWaiter)?;
        let cur = self.waiters.as_slice()[wpos].terminal;
        match cur {
            WaitTerminal::Waiting => {
                if let Some(wm) = self.waiters.get_mut(wpos) {
                    wm.terminal = WaitTerminal::Cancelled;
                }
                Ok(WaitTerminal::Cancelled)
            }
            already => Ok(already),
        }
    }

    pub fn waiter_terminal(&self, waiter_id: u64) -> Result<WaitTerminal, SocketError> {
        self.waiters
            .as_slice()
            .iter()
            .find(|w| w.waiter_id == waiter_id)
            .map(|w| w.terminal)
            .ok_or(SocketError::InvalidWaiter)
    }

    pub fn active_waiter_count(&self) -> usize {
        self.waiters
            .as_slice()
            .iter()
            .filter(|w| w.terminal == WaitTerminal::Waiting)
            .count()
    }

    pub fn verify_invariants(&self) -> Result<(), SocketError> {
        for r in self.regions.as_slice() {
            let actual_pins = self
                .dma_pins
                .as_slice()
                .iter()
                .filter(|d| !d.retired && d.owner_region == r.region_id)
                .count() as u32;
            let actual_bytes: u64 = self
                .dma_pins
                .as_slice()
                .iter()
                .filter(|d| !d.retired && d.owner_region == r.region_id)
                .map(|d| d.byte_len)
                .sum();
            if actual_pins != r.pinned_dma_count || actual_bytes != r.pinned_dma_bytes {
                return Err(SocketError::InvariantViolation(
                    "region DMA pin count or bytes diverged (fos-j6mu)",
                ));
            }
            if r.lifecycle == RegionNetLifecycle::Closed && actual_pins != 0 {
                return Err(SocketError::InvariantViolation(
                    "region closed while DMA pin remained unretired (FOS-INV-24)",
                ));
            }
        }
        for w in self.waiters.as_slice() {
            if w.terminal == WaitTerminal::Waiting
                && self
                    .sockets
                    .as_slice()
                    .iter()
                    .any(|s| s.socket_id == w.socket_id && s.closed)
            {
                return Err(SocketError::InvariantViolation(
                    "pending reader waiter stranded on closed socket",
                ));
            }
        }
        Ok(())
    }
}

impl Default for SocketRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn public_create_socket_rejects_arbitrary_stream_loopback_peer_injection() {
        let mut rt = SocketRuntime::new();
        let mut budget = AllocBudget::unlimited();
        rt.register_region(1, &mut budget).unwrap();
        rt.register_region(2, &mut budget).unwrap();
        let victim = rt
            .create_socket(
                1,
                SocketKind::StreamNativePeer {
                    remote: SocketAddr {
                        ip: [203, 0, 113, 1],
                        port: 80,
                    },
                },
                SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
                &[],
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            rt.create_socket(
                2,
                SocketKind::StreamLoopback {
                    peer_socket: victim
                },
                SOCK_RIGHT_SEND,
                &[],
                &mut budget,
            ),
            Err(SocketError::InvalidSocket)
        );
        // Legitimate loopback pairs continue to work bidirectionally.
        let (a, b) = rt.create_loopback_pair(1, 2, &mut budget).unwrap();
        let mut obs = PeerObserver::new();
        assert_eq!(rt.send_stream(a, b"hi", &mut obs, &mut budget), Ok(2));
        let mut buf = [0u8; 8];
        assert_eq!(rt.recv_stream(b, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"hi");
    }
}
