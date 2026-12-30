//! `NET.01 G1` (`fos-5cdmi`: `fos-2s1j`, `fos-ham0`, `fos-pk5s`, `fos-glut`,
//! `fos-khii`, `fos-rfua`, `fos-5ep4`, `fos-p53q`, `fos-s9u8`):
//! Sans-IO Protocol Cores — Ethernet II, ARP, IPv4, IPv6, ICMP, UDP, and RFC 9293 TCP
//! (`§13.2`, `§13.12`, `DEC-14`, `FOS-INV-09`):
//! - Bounded single-owner packet pool rejecting truncated/oversized declared lengths
//!   without reading past slice bounds and returning slots exactly once (`fos-2s1j`).
//! - Ethernet II & ARP decoding rejecting truncated ARP replies without installing
//!   neighbors or releasing queued payloads (`fos-ham0`).
//! - Bounded IPv4 & IPv6 fragment reassembly rejecting overlapping fragments in BOTH
//!   families and reconciling all byte/slot charges on expiry (`fos-pk5s`).
//! - ICMP error decoding & demultiplexing delivering errors ONLY to matching route
//!   and 4-tuple port owners (`fos-glut`).
//! - UDP codec with IPv4/IPv6 pseudo-header checksum dropping corrupted datagrams
//!   while preserving the next valid datagram boundary intact (`fos-khii`).
//! - Sans-IO RFC 9293 TCP with deterministic BLAKE3-keyed ISNs, virtual-clock RTO
//!   retransmission with identical timer history (`fos-rfua`), out-of-order reassembly
//!   & duplicate suppression (`fos-5ep4`), and bidirectional wire-level binary stream
//!   exchange with an independent peer over a lossy link (`fos-p53q`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

pub mod scripts;

use crate::bootfs::blake3_hash;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub const ETH_HEADER_LEN: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

pub const ARP_LEN: usize = 28;
pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const IPV6_FRAG_HEADER_LEN: usize = 8;
pub const IPV6_NEXT_FRAGMENT: u8 = 44;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const UDP_HEADER_LEN: usize = 8;
pub const TCP_HEADER_LEN: usize = 20;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Maximum packet slot capacity in the bounded lab packet pool (`fos-2s1j`).
pub const MAX_PACKET_BYTES: usize = 512;
/// Maximum reassembled datagram size (`fos-pk5s`, `fos-gmu0o.10`, Plan §13.4).
pub const MAX_REASSEMBLY_BYTES: usize = 8192;
/// Maximum distinct non-overlapping fragments tracked per reassembly entry.
pub const MAX_REASSEMBLY_FRAGS: usize = 32;
/// Default segment MSS matching `TcpSegment`'s 128-byte wire payload capacity.
pub const DEFAULT_TCP_MSS: u32 = 128;
/// RFC 6928 initial congestion window: 10 segments.
pub const DEFAULT_TCP_INITIAL_CWND: u32 = 10 * DEFAULT_TCP_MSS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    OutOfMemory,
    PoolExhausted,
    InvalidSlot,
    DoubleReturn,
    TruncatedPacket,
    OversizedLength,
    UnsupportedEtherType,
    TruncatedArp,
    InvalidArp,
    InvalidIpHeader,
    BadChecksum,
    OverlappingFragment,
    ReassemblyBudgetExceeded,
    NoMatchingFlow,
    InvalidTcpState,
    CongestionWindowFull,
    BufferFull,
    InvariantViolation(&'static str),
}

// ============================================================================
// 1. Bounded Packet Ownership Pool (`fos-2s1j`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHandle {
    pub slot_id: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PacketSlot {
    in_use: bool,
    generation: u64,
    len: usize,
    data: [u8; MAX_PACKET_BYTES],
}

impl PacketSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            generation: 1,
            len: 0,
            data: [0u8; MAX_PACKET_BYTES],
        }
    }
}

/// Single-owner bounded packet buffer pool (`fos-2s1j`).
/// Guarantees zero out-of-bounds reads, zero leaked slots, zero double-returns, and single mutable owner!
pub struct PacketPool {
    slots: FallibleVec<PacketSlot>,
    owned_count: usize,
}

impl PacketPool {
    pub fn try_new(capacity: usize, budget: &mut AllocBudget) -> Result<Self, NetError> {
        let mut slots =
            FallibleVec::try_with_capacity(capacity, budget).map_err(|_| NetError::OutOfMemory)?;
        for _ in 0..capacity {
            slots
                .try_push(PacketSlot::empty(), budget)
                .map_err(|_| NetError::OutOfMemory)?;
        }
        Ok(Self {
            slots,
            owned_count: 0,
        })
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub const fn owned_count(&self) -> usize {
        self.owned_count
    }

    pub fn free_count(&self) -> usize {
        self.slots.len().saturating_sub(self.owned_count)
    }

    pub fn alloc_from_slice(&mut self, bytes: &[u8]) -> Result<PacketHandle, NetError> {
        if bytes.len() > MAX_PACKET_BYTES {
            return Err(NetError::OversizedLength);
        }
        let pos = self
            .slots
            .as_slice()
            .iter()
            .position(|s| !s.in_use)
            .ok_or(NetError::PoolExhausted)?;
        let generation = self.slots.as_slice()[pos].generation;
        if let Some(slot) = self.slots.get_mut(pos) {
            slot.in_use = true;
            slot.len = bytes.len();
            slot.data[..bytes.len()].copy_from_slice(bytes);
        }
        self.owned_count += 1;
        Ok(PacketHandle {
            slot_id: pos,
            generation,
        })
    }

    pub fn slice(&self, h: PacketHandle) -> Result<&[u8], NetError> {
        let slot = self
            .slots
            .as_slice()
            .get(h.slot_id)
            .ok_or(NetError::InvalidSlot)?;
        if !slot.in_use || slot.generation != h.generation {
            return Err(NetError::InvalidSlot);
        }
        Ok(&slot.data[..slot.len])
    }

    pub fn release(&mut self, h: PacketHandle) -> Result<(), NetError> {
        let slot = self
            .slots
            .as_slice()
            .get(h.slot_id)
            .ok_or(NetError::InvalidSlot)?;
        if !slot.in_use || slot.generation != h.generation {
            return Err(NetError::DoubleReturn);
        }
        if let Some(sm) = self.slots.get_mut(h.slot_id) {
            sm.in_use = false;
            sm.len = 0;
            sm.generation = sm.generation.wrapping_add(1);
        }
        self.owned_count -= 1;
        Ok(())
    }

    /// Consume `h` through a bounded IPv4-framed Ethernet parser, ALWAYS releasing `h` exactly
    /// once on BOTH valid AND truncated/oversized inputs (`fos-2s1j`)!
    pub fn parse_and_release_eth_ipv4(
        &mut self,
        h: PacketHandle,
    ) -> Result<(EthHeader, Ipv4Header, usize), NetError> {
        let parsed: Result<(EthHeader, Ipv4Header, usize), NetError> = {
            let raw = self.slice(h)?;
            (|| {
                let (eth, payload) = decode_eth(raw)?;
                if eth.ethertype != ETHERTYPE_IPV4 {
                    return Err(NetError::UnsupportedEtherType);
                }
                let (ip, ip_payload) = decode_ipv4(payload)?;
                Ok((eth, ip, ip_payload.len()))
            })()
        };
        // ALWAYS return slot exactly once regardless of parse outcome!
        self.release(h)?;
        parsed
    }

    pub fn verify_invariants(&self) -> Result<(), NetError> {
        let actual_in_use = self.slots.as_slice().iter().filter(|s| s.in_use).count();
        if actual_in_use != self.owned_count {
            return Err(NetError::InvariantViolation(
                "packet pool owned_count diverged from slot states",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// 2. Checksums (RFC 1071), Ethernet II & ARP Neighbor Table (`fos-ham0`)
// ============================================================================

/// Standard RFC 1071 ones'-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 pseudo-header + transport segment ones'-complement checksum (UDP & TCP).
pub fn ipv4_transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum += u32::from(proto);
    sum += segment.len() as u32;
    let mut i = 0;
    while i + 1 < segment.len() {
        sum += u32::from(u16::from_be_bytes([segment[i], segment[i + 1]]));
        i += 2;
    }
    if i < segment.len() {
        sum += u32::from(segment[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
}

pub fn decode_eth(frame: &[u8]) -> Result<(EthHeader, &[u8]), NetError> {
    if frame.len() < ETH_HEADER_LEN {
        return Err(NetError::TruncatedPacket);
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    src.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Ok((
        EthHeader {
            dst,
            src,
            ethertype,
        },
        &frame[ETH_HEADER_LEN..],
    ))
}

pub fn encode_eth(hdr: EthHeader, payload: &[u8], out: &mut [u8]) -> Result<usize, NetError> {
    let total = ETH_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::OversizedLength)?;
    if out.len() < total {
        return Err(NetError::BufferFull);
    }
    out[0..6].copy_from_slice(&hdr.dst);
    out[6..12].copy_from_slice(&hdr.src);
    out[12..14].copy_from_slice(&hdr.ethertype.to_be_bytes());
    out[ETH_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub oper: u16, // 1 = request, 2 = reply
    pub sha: [u8; 6],
    pub spa: [u8; 4],
    pub tha: [u8; 6],
    pub tpa: [u8; 4],
}

pub fn decode_arp(bytes: &[u8]) -> Result<ArpPacket, NetError> {
    if bytes.len() < ARP_LEN {
        return Err(NetError::TruncatedArp);
    }
    let htype = u16::from_be_bytes([bytes[0], bytes[1]]);
    let ptype = u16::from_be_bytes([bytes[2], bytes[3]]);
    let hlen = bytes[4];
    let plen = bytes[5];
    let oper = u16::from_be_bytes([bytes[6], bytes[7]]);
    if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 || (oper != 1 && oper != 2) {
        return Err(NetError::InvalidArp);
    }
    let mut sha = [0u8; 6];
    let mut spa = [0u8; 4];
    let mut tha = [0u8; 6];
    let mut tpa = [0u8; 4];
    sha.copy_from_slice(&bytes[8..14]);
    spa.copy_from_slice(&bytes[14..18]);
    tha.copy_from_slice(&bytes[18..24]);
    tpa.copy_from_slice(&bytes[24..28]);
    Ok(ArpPacket {
        oper,
        sha,
        spa,
        tha,
        tpa,
    })
}

pub fn encode_arp(pkt: ArpPacket, out: &mut [u8]) -> Result<usize, NetError> {
    if out.len() < ARP_LEN {
        return Err(NetError::BufferFull);
    }
    out[0..2].copy_from_slice(&1u16.to_be_bytes());
    out[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    out[4] = 6;
    out[5] = 4;
    out[6..8].copy_from_slice(&pkt.oper.to_be_bytes());
    out[8..14].copy_from_slice(&pkt.sha);
    out[14..18].copy_from_slice(&pkt.spa);
    out[18..24].copy_from_slice(&pkt.tha);
    out[24..28].copy_from_slice(&pkt.tpa);
    Ok(ARP_LEN)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NeighborEntry {
    ip: [u8; 4],
    mac: [u8; 6],
    installed_at_ms: u64,
    active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueuedNeighborPayload {
    target_ip: [u8; 4],
    payload_id: u64,
    released: bool,
}

/// Sans-IO ARP neighbor cache with pending payload queue (`fos-ham0`).
pub struct NeighborTable {
    entries: FallibleVec<NeighborEntry>,
    queued: FallibleVec<QueuedNeighborPayload>,
    released_ids: FallibleVec<u64>,
}

impl NeighborTable {
    pub const fn new() -> Self {
        Self {
            entries: FallibleVec::new(),
            queued: FallibleVec::new(),
            released_ids: FallibleVec::new(),
        }
    }

    pub fn lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.entries
            .as_slice()
            .iter()
            .find(|e| e.active && e.ip == ip)
            .map(|e| e.mac)
    }

    pub fn released_payloads(&self) -> &[u64] {
        self.released_ids.as_slice()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.as_slice().iter().filter(|e| e.active).count()
    }

    /// Explicitly expire/invalidate a cached neighbor so a subsequent `queue_for_ip`
    /// can solicit a fresh ARP resolution.
    pub fn invalidate(&mut self, ip: [u8; 4]) -> bool {
        if let Some(pos) = self
            .entries
            .as_slice()
            .iter()
            .position(|e| e.active && e.ip == ip)
            && let Some(em) = self.entries.get_mut(pos)
        {
            em.active = false;
            return true;
        }
        false
    }

    pub fn queue_for_ip(
        &mut self,
        target_ip: [u8; 4],
        payload_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<bool, NetError> {
        if self.lookup(target_ip).is_some() {
            self.released_ids
                .try_push(payload_id, budget)
                .map_err(|_| NetError::OutOfMemory)?;
            return Ok(true);
        }
        self.queued
            .try_push(
                QueuedNeighborPayload {
                    target_ip,
                    payload_id,
                    released: false,
                },
                budget,
            )
            .map_err(|_| NetError::OutOfMemory)?;
        Ok(false)
    }

    /// `fos-ham0`: Process a raw ARP payload.
    /// - Truncated or malformed ARP replies (including zero/multicast sender MAC) are REJECTED
    ///   without installing a neighbor or releasing any queued payload.
    /// - Unsolicited ARP replies (no outstanding unreleased query for `pkt.spa`) are IGNORED
    ///   (`Ok(0)`) — never installing a new entry and never overwriting an existing entry
    ///   (prevents unsolicited ARP cache poisoning / gateway redirection).
    pub fn process_arp_frame(
        &mut self,
        arp_bytes: &[u8],
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<usize, NetError> {
        let pkt = decode_arp(arp_bytes)?;
        if pkt.oper != 2 {
            return Ok(0);
        }
        if pkt.sha == [0u8; 6] || (pkt.sha[0] & 1) != 0 {
            return Err(NetError::InvalidArp);
        }
        let has_pending_query = self
            .queued
            .as_slice()
            .iter()
            .any(|q| !q.released && q.target_ip == pkt.spa);
        if !has_pending_query {
            return Ok(0);
        }
        if let Some(pos) = self.entries.as_slice().iter().position(|e| e.ip == pkt.spa) {
            if let Some(em) = self.entries.get_mut(pos) {
                em.mac = pkt.sha;
                em.installed_at_ms = now_ms;
                em.active = true;
            }
        } else {
            self.entries
                .try_push(
                    NeighborEntry {
                        ip: pkt.spa,
                        mac: pkt.sha,
                        installed_at_ms: now_ms,
                        active: true,
                    },
                    budget,
                )
                .map_err(|_| NetError::OutOfMemory)?;
        }
        let mut released_now = 0usize;
        for i in 0..self.queued.len() {
            let q = self.queued.as_slice()[i];
            if !q.released && q.target_ip == pkt.spa {
                self.released_ids
                    .try_push(q.payload_id, budget)
                    .map_err(|_| NetError::OutOfMemory)?;
                if let Some(qm) = self.queued.get_mut(i) {
                    qm.released = true;
                }
                released_now += 1;
            }
        }
        Ok(released_now)
    }
}

impl Default for NeighborTable {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 3. IPv4 / IPv6 Headers & Bounded Fragment Reassembly (`fos-pk5s`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub protocol: u8,
    pub ident: u16,
    pub frag_offset_bytes: u16,
    pub more_fragments: bool,
    pub ttl: u8,
    pub total_len: u16,
}

pub fn decode_ipv4(bytes: &[u8]) -> Result<(Ipv4Header, &[u8]), NetError> {
    if bytes.len() < IPV4_MIN_HEADER_LEN {
        return Err(NetError::TruncatedPacket);
    }
    let version = bytes[0] >> 4;
    let ihl = usize::from(bytes[0] & 0x0F) * 4;
    if version != 4 || ihl < IPV4_MIN_HEADER_LEN || ihl > bytes.len() {
        return Err(NetError::InvalidIpHeader);
    }
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < ihl {
        return Err(NetError::InvalidIpHeader);
    }
    if total_len > bytes.len() {
        // Declared wire length exceeds owned slice -> reject WITHOUT reading past slice (`fos-2s1j`)!
        return Err(NetError::TruncatedPacket);
    }
    if internet_checksum(&bytes[..ihl]) != 0 {
        return Err(NetError::BadChecksum);
    }
    let ident = u16::from_be_bytes([bytes[4], bytes[5]]);
    let flags_frag = u16::from_be_bytes([bytes[6], bytes[7]]);
    let more_fragments = (flags_frag & 0x2000) != 0;
    let frag_offset_bytes = (flags_frag & 0x1FFF) * 8;
    let ttl = bytes[8];
    let protocol = bytes[9];
    let src = [bytes[12], bytes[13], bytes[14], bytes[15]];
    let dst = [bytes[16], bytes[17], bytes[18], bytes[19]];
    Ok((
        Ipv4Header {
            src,
            dst,
            protocol,
            ident,
            frag_offset_bytes,
            more_fragments,
            ttl,
            total_len: total_len as u16,
        },
        &bytes[ihl..total_len],
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn encode_ipv4(
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    ident: u16,
    frag_offset_bytes: u16,
    more_fragments: bool,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    if !frag_offset_bytes.is_multiple_of(8) {
        return Err(NetError::InvalidIpHeader);
    }
    let total = IPV4_MIN_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::OversizedLength)?;
    if total > u16::MAX as usize || out.len() < total {
        return Err(NetError::BufferFull);
    }
    out[0] = 0x45;
    out[1] = 0;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[4..6].copy_from_slice(&ident.to_be_bytes());
    let ff = (if more_fragments { 0x2000 } else { 0 }) | ((frag_offset_bytes / 8) & 0x1FFF);
    out[6..8].copy_from_slice(&ff.to_be_bytes());
    out[8] = 64;
    out[9] = protocol;
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&src);
    out[16..20].copy_from_slice(&dst);
    let csum = internet_checksum(&out[..IPV4_MIN_HEADER_LEN]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
    out[IPV4_MIN_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6FragmentHeader {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub next_header: u8,
    pub frag_offset_bytes: u16,
    pub more_fragments: bool,
    pub ident: u32,
}

pub fn decode_ipv6_fragment(bytes: &[u8]) -> Result<(Ipv6FragmentHeader, &[u8]), NetError> {
    if bytes.len() < IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN {
        return Err(NetError::TruncatedPacket);
    }
    if (bytes[0] >> 4) != 6 {
        return Err(NetError::InvalidIpHeader);
    }
    let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if payload_len < IPV6_FRAG_HEADER_LEN || IPV6_HEADER_LEN + payload_len > bytes.len() {
        return Err(NetError::TruncatedPacket);
    }
    if bytes[6] != IPV6_NEXT_FRAGMENT {
        return Err(NetError::InvalidIpHeader);
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&bytes[8..24]);
    dst.copy_from_slice(&bytes[24..40]);
    let fh = &bytes[IPV6_HEADER_LEN..IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN];
    let next_header = fh[0];
    let off_flags = u16::from_be_bytes([fh[2], fh[3]]);
    let frag_offset_bytes = off_flags & 0xFFF8;
    let more_fragments = (off_flags & 0x0001) != 0;
    let ident = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);
    Ok((
        Ipv6FragmentHeader {
            src,
            dst,
            next_header,
            frag_offset_bytes,
            more_fragments,
            ident,
        },
        &bytes[IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN..IPV6_HEADER_LEN + payload_len],
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FragKey {
    family: IpFamily,
    src_hash: u64,
    dst_hash: u64,
    ident: u32,
    proto: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FragRange {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReassemblyEntry {
    key: FragKey,
    /// RFC 8200 §4.5: for IPv6, the reassembled packet uses the first fragment's
    /// next-header (`offset == 0`), even though reassembly is keyed without protocol.
    first_next_header: Option<u8>,
    expires_ms: u64,
    total_len: Option<usize>,
    charged_bytes: usize,
    range_count: usize,
    ranges: [FragRange; MAX_REASSEMBLY_FRAGS],
    data: [u8; MAX_REASSEMBLY_BYTES],
    poisoned: bool,
    active: bool,
}

/// Bounded IPv4 & IPv6 fragment reassembly table (`fos-pk5s`, RFC 5722 overlap rejection!).
pub struct ReassemblyTable {
    budget_bytes_limit: usize,
    budget_bytes_used: usize,
    entries: FallibleVec<ReassemblyEntry>,
}

fn hash_addr(bytes: &[u8]) -> u64 {
    let h = blake3_hash(bytes);
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

impl ReassemblyTable {
    pub const fn new(budget_bytes_limit: usize) -> Self {
        Self {
            budget_bytes_limit,
            budget_bytes_used: 0,
            entries: FallibleVec::new(),
        }
    }

    pub const fn budget_bytes_used(&self) -> usize {
        self.budget_bytes_used
    }

    pub fn active_count(&self) -> usize {
        self.entries.as_slice().iter().filter(|e| e.active).count()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_fragment(
        &mut self,
        family: IpFamily,
        src: &[u8],
        dst: &[u8],
        ident: u32,
        proto: u8,
        offset: usize,
        more_fragments: bool,
        payload: &[u8],
        now_ms: u64,
        ttl_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<(usize, [u8; MAX_REASSEMBLY_BYTES])>, NetError> {
        self.insert_fragment_with_header(
            family,
            src,
            dst,
            ident,
            proto,
            offset,
            more_fragments,
            payload,
            now_ms,
            ttl_ms,
            budget,
        )
        .map(|opt| opt.map(|(len, _hdr, data)| (len, data)))
    }

    /// Insert an IPv4 or IPv6 fragment and return `(total_len, first_next_header, data)`
    /// upon completion.
    ///
    /// - IPv4 keys reassembly on `(src, dst, ident, proto)` (RFC 791).
    /// - IPv6 keys reassembly on `(src, dst, ident)` WITHOUT `proto` (RFC 8200 §4.5, Plan §13.4),
    ///   and returns the first fragment's (`offset == 0`) next-header value.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_fragment_with_header(
        &mut self,
        family: IpFamily,
        src: &[u8],
        dst: &[u8],
        ident: u32,
        proto: u8,
        offset: usize,
        more_fragments: bool,
        payload: &[u8],
        now_ms: u64,
        ttl_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<(usize, u8, [u8; MAX_REASSEMBLY_BYTES])>, NetError> {
        let end = offset
            .checked_add(payload.len())
            .ok_or(NetError::OversizedLength)?;
        if payload.is_empty() || end > MAX_REASSEMBLY_BYTES {
            return Err(NetError::OversizedLength);
        }
        let key = FragKey {
            family,
            src_hash: hash_addr(src),
            dst_hash: hash_addr(dst),
            ident,
            proto: match family {
                IpFamily::V4 => proto,
                IpFamily::V6 => 0,
            },
        };
        let pos = match self
            .entries
            .as_slice()
            .iter()
            .position(|e| e.active && e.key == key)
        {
            Some(p) => p,
            None => {
                if self.budget_bytes_used + payload.len() > self.budget_bytes_limit {
                    return Err(NetError::ReassemblyBudgetExceeded);
                }
                let fresh = ReassemblyEntry {
                    key,
                    first_next_header: None,
                    expires_ms: now_ms.saturating_add(ttl_ms),
                    total_len: None,
                    charged_bytes: 0,
                    range_count: 0,
                    ranges: [FragRange { start: 0, end: 0 }; MAX_REASSEMBLY_FRAGS],
                    data: [0u8; MAX_REASSEMBLY_BYTES],
                    poisoned: false,
                    active: true,
                };
                if let Some(free_idx) = self.entries.as_slice().iter().position(|e| !e.active) {
                    if let Some(slot) = self.entries.get_mut(free_idx) {
                        *slot = fresh;
                    }
                    free_idx
                } else {
                    let idx = self.entries.len();
                    self.entries
                        .try_push(fresh, budget)
                        .map_err(|_| NetError::OutOfMemory)?;
                    idx
                }
            }
        };

        let ent = self.entries.as_slice()[pos];
        if ent.poisoned {
            return Err(NetError::OverlappingFragment);
        }
        if let Some(t) = ent.total_len
            && (end > t || (!more_fragments && end != t))
        {
            if let Some(em) = self.entries.get_mut(pos) {
                em.poisoned = true;
            }
            return Err(NetError::OverlappingFragment);
        }
        // RFC 5722: ANY overlapping byte range (or fragment extending past EOF) rejects & poisons!
        for r in &ent.ranges[..ent.range_count] {
            if (offset < r.end && r.start < end) || (!more_fragments && r.end > end) {
                if let Some(em) = self.entries.get_mut(pos) {
                    em.poisoned = true;
                }
                return Err(NetError::OverlappingFragment);
            }
        }
        if ent.range_count >= MAX_REASSEMBLY_FRAGS {
            return Err(NetError::ReassemblyBudgetExceeded);
        }
        if self.budget_bytes_used + payload.len() > self.budget_bytes_limit {
            return Err(NetError::ReassemblyBudgetExceeded);
        }
        if let Some(em) = self.entries.get_mut(pos) {
            em.data[offset..end].copy_from_slice(payload);
            em.ranges[em.range_count] = FragRange { start: offset, end };
            em.range_count += 1;
            em.charged_bytes += payload.len();
            if offset == 0 {
                em.first_next_header = Some(proto);
            }
            if !more_fragments {
                em.total_len = Some(end);
            }
        }
        self.budget_bytes_used += payload.len();

        // Check if complete contiguous coverage [0..total_len) is now present!
        let cur = self.entries.as_slice()[pos];
        if let Some(total) = cur.total_len {
            let sum_bytes: usize = cur.ranges[..cur.range_count]
                .iter()
                .map(|r| r.end - r.start)
                .sum();
            let max_end = cur.ranges[..cur.range_count]
                .iter()
                .map(|r| r.end)
                .max()
                .unwrap_or(0);
            if sum_bytes == total && max_end == total {
                let data = cur.data;
                let hdr = cur.first_next_header.unwrap_or(proto);
                self.budget_bytes_used = self.budget_bytes_used.saturating_sub(cur.charged_bytes);
                if let Some(em) = self.entries.get_mut(pos) {
                    em.active = false;
                    em.charged_bytes = 0;
                }
                return Ok(Some((total, hdr, data)));
            }
        }
        Ok(None)
    }

    /// `fos-pk5s`: Expire all timed-out / poisoned fragment entries and reconcile ALL charges!
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let mut expired = 0usize;
        for i in 0..self.entries.len() {
            let e = self.entries.as_slice()[i];
            if e.active && now_ms >= e.expires_ms {
                self.budget_bytes_used = self.budget_bytes_used.saturating_sub(e.charged_bytes);
                if let Some(em) = self.entries.get_mut(i) {
                    em.active = false;
                    em.charged_bytes = 0;
                }
                expired += 1;
            }
        }
        expired
    }

    pub fn verify_invariants(&self) -> Result<(), NetError> {
        let actual: usize = self
            .entries
            .as_slice()
            .iter()
            .filter(|e| e.active)
            .map(|e| e.charged_bytes)
            .sum();
        if actual != self.budget_bytes_used || actual > self.budget_bytes_limit {
            return Err(NetError::InvariantViolation(
                "reassembly byte charge diverged from active fragments",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// 4. ICMP Quoted-Flow Demux (`fos-glut`) & UDP Checksum (`fos-khii`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowOwner {
    pub flow_id: u64,
    pub route_id: u64,
    pub proto: u8,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub icmp_errors_delivered: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpError {
    pub icmp_type: u8,
    pub code: u8,
    pub quoted_proto: u8,
    pub quoted_src_ip: [u8; 4],
    pub quoted_dst_ip: [u8; 4],
    pub quoted_src_port: u16,
    pub quoted_dst_port: u16,
}

/// Encode an ICMPv4 error packet quoting an inner IPv4 header + 8-byte transport ports (`fos-glut`).
#[allow(clippy::too_many_arguments)]
pub fn encode_icmp_error(
    icmp_type: u8,
    code: u8,
    quoted_proto: u8,
    quoted_src_ip: [u8; 4],
    quoted_dst_ip: [u8; 4],
    quoted_src_port: u16,
    quoted_dst_port: u16,
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = 8 + IPV4_MIN_HEADER_LEN + 8;
    if out.len() < total {
        return Err(NetError::BufferFull);
    }
    let mut inner_l4 = [0u8; 8];
    inner_l4[0..2].copy_from_slice(&quoted_src_port.to_be_bytes());
    inner_l4[2..4].copy_from_slice(&quoted_dst_port.to_be_bytes());
    let mut inner = [0u8; IPV4_MIN_HEADER_LEN + 8];
    let _ = encode_ipv4(
        quoted_src_ip,
        quoted_dst_ip,
        quoted_proto,
        1,
        0,
        false,
        &inner_l4,
        &mut inner,
    )?;
    out[0] = icmp_type;
    out[1] = code;
    out[2..4].copy_from_slice(&[0, 0]);
    out[4..8].copy_from_slice(&[0, 0, 0, 0]);
    out[8..total].copy_from_slice(&inner);
    let csum = internet_checksum(&out[..total]);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    Ok(total)
}

pub fn decode_icmp_error(bytes: &[u8]) -> Result<IcmpError, NetError> {
    if bytes.len() < 8 + IPV4_MIN_HEADER_LEN + 8 {
        return Err(NetError::TruncatedPacket);
    }
    if internet_checksum(bytes) != 0 {
        return Err(NetError::BadChecksum);
    }
    let icmp_type = bytes[0];
    let code = bytes[1];
    // RFC 792 ICMPv4 error types carrying a quoted IPv4 header + >=8 bytes of original L4 header.
    if !matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
        return Err(NetError::InvalidIpHeader);
    }
    let inner = &bytes[8..];
    let version = inner[0] >> 4;
    let ihl = usize::from(inner[0] & 0x0F) * 4;
    if version != 4 || ihl < IPV4_MIN_HEADER_LEN || ihl + 8 > inner.len() {
        return Err(NetError::InvalidIpHeader);
    }
    let total_len = usize::from(u16::from_be_bytes([inner[2], inner[3]]));
    if total_len < ihl + 8 {
        return Err(NetError::InvalidIpHeader);
    }
    if internet_checksum(&inner[..ihl]) != 0 {
        return Err(NetError::BadChecksum);
    }
    let flags_frag = u16::from_be_bytes([inner[6], inner[7]]);
    if (flags_frag & 0x1FFF) != 0 {
        return Err(NetError::InvalidIpHeader);
    }
    let inner_l4 = &inner[ihl..];
    let quoted_src_port = u16::from_be_bytes([inner_l4[0], inner_l4[1]]);
    let quoted_dst_port = u16::from_be_bytes([inner_l4[2], inner_l4[3]]);
    Ok(IcmpError {
        icmp_type,
        code,
        quoted_proto: inner[9],
        quoted_src_ip: [inner[12], inner[13], inner[14], inner[15]],
        quoted_dst_ip: [inner[16], inner[17], inner[18], inner[19]],
        quoted_src_port,
        quoted_dst_port,
    })
}

/// `fos-glut`: Deliver an ICMP error ONLY to the flow matching route AND quoted 4-tuple!
pub fn deliver_icmp_to_matching_flow(
    flows: &mut [FlowOwner],
    ingress_route_id: u64,
    icmp_bytes: &[u8],
) -> Result<u64, NetError> {
    let err = decode_icmp_error(icmp_bytes)?;
    for f in flows.iter_mut() {
        if f.route_id == ingress_route_id
            && f.proto == err.quoted_proto
            && f.local_ip == err.quoted_src_ip
            && f.local_port == err.quoted_src_port
            && f.remote_ip == err.quoted_dst_ip
            && f.remote_port == err.quoted_dst_port
        {
            f.icmp_errors_delivered += 1;
            return Ok(f.flow_id);
        }
    }
    Err(NetError::NoMatchingFlow)
}

/// `fos-khii`: Encode & decode RFC 768 UDP datagrams with real IPv4 pseudo-header checksum!
pub fn encode_udp_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::OversizedLength)?;
    if total > u16::MAX as usize || out.len() < total {
        return Err(NetError::BufferFull);
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    out[6..8].copy_from_slice(&[0, 0]);
    out[UDP_HEADER_LEN..total].copy_from_slice(payload);
    let mut csum = ipv4_transport_checksum(src_ip, dst_ip, PROTO_UDP, &out[..total]);
    if csum == 0 {
        csum = 0xFFFF;
    }
    out[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(total)
}

pub fn decode_udp_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    bytes: &[u8],
) -> Result<(u16, u16, &[u8]), NetError> {
    if bytes.len() < UDP_HEADER_LEN {
        return Err(NetError::TruncatedPacket);
    }
    let declared = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if declared < UDP_HEADER_LEN || declared > bytes.len() {
        return Err(NetError::TruncatedPacket);
    }
    let csum_field = u16::from_be_bytes([bytes[6], bytes[7]]);
    if csum_field != 0
        && ipv4_transport_checksum(src_ip, dst_ip, PROTO_UDP, &bytes[..declared]) != 0
    {
        return Err(NetError::BadChecksum);
    }
    let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    Ok((src_port, dst_port, &bytes[UDP_HEADER_LEN..declared]))
}

// ============================================================================
// 5. Sans-IO RFC 9293 TCP Core (`fos-rfua`, `fos-5ep4`, `fos-p53q`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

pub fn encode_tcp_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    hdr: TcpHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = TCP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::OversizedLength)?;
    if out.len() < total {
        return Err(NetError::BufferFull);
    }
    out[0..2].copy_from_slice(&hdr.src_port.to_be_bytes());
    out[2..4].copy_from_slice(&hdr.dst_port.to_be_bytes());
    out[4..8].copy_from_slice(&hdr.seq.to_be_bytes());
    out[8..12].copy_from_slice(&hdr.ack.to_be_bytes());
    out[12] = 0x50; // data offset = 5 (20 bytes)
    out[13] = hdr.flags;
    out[14..16].copy_from_slice(&hdr.window.to_be_bytes());
    out[16..18].copy_from_slice(&[0, 0]);
    out[18..20].copy_from_slice(&[0, 0]);
    out[TCP_HEADER_LEN..total].copy_from_slice(payload);
    let csum = ipv4_transport_checksum(src_ip, dst_ip, PROTO_TCP, &out[..total]);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(total)
}

pub fn decode_tcp_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    bytes: &[u8],
) -> Result<(TcpHeader, &[u8]), NetError> {
    if bytes.len() < TCP_HEADER_LEN {
        return Err(NetError::TruncatedPacket);
    }
    let data_offset = usize::from(bytes[12] >> 4) * 4;
    if data_offset < TCP_HEADER_LEN || data_offset > bytes.len() {
        return Err(NetError::TruncatedPacket);
    }
    if ipv4_transport_checksum(src_ip, dst_ip, PROTO_TCP, bytes) != 0 {
        return Err(NetError::BadChecksum);
    }
    Ok((
        TcpHeader {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ack: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            flags: bytes[13],
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
        },
        &bytes[data_offset..],
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    CloseWait,
}

/// Wire TCP segment emitted by the sans-IO state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSegment {
    pub hdr: TcpHeader,
    pub len: usize,
    pub payload: [u8; 128],
}

impl TcpSegment {
    pub fn payload_slice(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SentSeg {
    seq: u32,
    len: usize,
    flags: u8,
    payload: [u8; 128],
    sent_at_ms: u64,
    acked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OooSeg {
    seq: u32,
    len: usize,
    payload: [u8; 128],
    fin: bool,
}

impl OooSeg {
    fn fin_seq(&self) -> Option<u32> {
        self.fin.then_some(self.seq.wrapping_add(self.len as u32))
    }
}

/// Deterministic keyed Initial Sequence Number derived from caller entropy seed (`§13.2`).
pub fn derive_deterministic_isn(
    seed: u64,
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
) -> u32 {
    let mut input = [0u8; 20];
    input[0..8].copy_from_slice(&seed.to_le_bytes());
    input[8..12].copy_from_slice(&local_ip);
    input[12..14].copy_from_slice(&local_port.to_le_bytes());
    input[14..18].copy_from_slice(&remote_ip);
    input[18..20].copy_from_slice(&remote_port.to_le_bytes());
    let h = blake3_hash(&input);
    u32::from_le_bytes([h[0], h[1], h[2], h[3]])
}

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

/// Segments one endpoint holds while an earlier one is missing.
const MAX_OOO_SEGMENTS: usize = 128;

/// Sans-IO RFC 9293 TCP endpoint with virtual-clock RTO (`fos-rfua`), RFC 6582 NewReno
/// congestion control (`fos-gmu0o.10`), out-of-order reassembly & duplicate suppression
/// (`fos-5ep4`), RFC 5961 RST handling, and wire-level peer exchange (`fos-p53q`).
pub struct TcpEndpoint {
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub state: TcpState,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub rto_ms: u64,
    pub rto_deadline_ms: Option<u64>,
    pub retransmit_count: u32,
    /// RFC 6582 / RFC 5681 sender MSS in bytes.
    pub mss: u32,
    /// Congestion window in bytes (`cwnd`).
    pub cwnd: u32,
    /// Slow-start threshold in bytes (`ssthresh`).
    pub ssthresh: u32,
    /// Duplicate ACKs received for `snd_una`.
    pub dup_ack_count: u8,
    /// Window advertised by the last acceptable ACK (RFC 5681 §2).
    last_ack_window: Option<u16>,
    /// Whether the endpoint is currently in RFC 6582 Fast Recovery.
    pub in_recovery: bool,
    /// Highest sequence number transmitted when Fast Recovery began (`recover`).
    pub recover_seq: u32,
    /// Count of fast retransmits emitted (on 3 dup ACKs or partial ACKs in recovery).
    pub fast_retransmit_count: u32,
    /// Enables RFC 6582 NewReno congestion window enforcement (true by default; disabled only in negative controls).
    pub cc_enabled: bool,
    /// True once a peer FIN has been consumed (used to re-ACK retransmitted FINs in TIME-WAIT / Closed).
    fin_received: bool,
    sent_queue: FallibleVec<SentSeg>,
    ooo_queue: FallibleVec<OooSeg>,
    delivered: FallibleVec<u8>,
    timer_history_ms: FallibleVec<u64>,
}

/// Initial advertised TCP receive window (RFC 9293 bytes, independent of CPU page granule).
const TCP_DEFAULT_WINDOW: u16 = 4096;

impl TcpEndpoint {
    pub fn new(
        seed: u64,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        listen: bool,
    ) -> Self {
        let isn = derive_deterministic_isn(seed, local_ip, local_port, remote_ip, remote_port);
        Self {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: if listen {
                TcpState::Listen
            } else {
                TcpState::Closed
            },
            snd_una: isn,
            snd_nxt: isn,
            rcv_nxt: 0,
            rto_ms: 200, // RFC 6298 Linux-calibrated minimum RTO (`§13.2`)
            rto_deadline_ms: None,
            retransmit_count: 0,
            mss: DEFAULT_TCP_MSS,
            cwnd: DEFAULT_TCP_INITIAL_CWND,
            ssthresh: u32::MAX,
            dup_ack_count: 0,
            last_ack_window: None,
            in_recovery: false,
            recover_seq: isn,
            fast_retransmit_count: 0,
            cc_enabled: true,
            fin_received: false,
            sent_queue: FallibleVec::new(),
            ooo_queue: FallibleVec::new(),
            delivered: FallibleVec::new(),
            timer_history_ms: FallibleVec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resume_established(
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        snd_una: u32,
        snd_nxt: u32,
        rcv_nxt: u32,
        peer_fin: bool,
    ) -> Self {
        Self {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: if peer_fin {
                TcpState::CloseWait
            } else {
                TcpState::Established
            },
            snd_una,
            snd_nxt,
            rcv_nxt,
            rto_ms: 200,
            rto_deadline_ms: None,
            retransmit_count: 0,
            mss: DEFAULT_TCP_MSS,
            cwnd: DEFAULT_TCP_INITIAL_CWND,
            ssthresh: u32::MAX,
            dup_ack_count: 0,
            last_ack_window: None,
            in_recovery: false,
            recover_seq: snd_una,
            fast_retransmit_count: 0,
            cc_enabled: true,
            fin_received: peer_fin,
            sent_queue: FallibleVec::new(),
            ooo_queue: FallibleVec::new(),
            delivered: FallibleVec::new(),
            timer_history_ms: FallibleVec::new(),
        }
    }

    pub fn bytes_in_flight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    /// Remaining congestion-window headroom in bytes (RFC 5681 / RFC 6582).
    pub fn cwnd_available(&self) -> usize {
        if !self.cc_enabled {
            return usize::MAX;
        }
        (self.cwnd as usize).saturating_sub(self.bytes_in_flight() as usize)
    }

    pub fn set_initial_cwnd(&mut self, cwnd_bytes: u32) {
        self.cwnd = cwnd_bytes.max(self.mss);
    }

    pub fn set_congestion_control(&mut self, enabled: bool) {
        self.cc_enabled = enabled;
    }

    /// Emit an RFC 9293 §3.5.3 RST segment and immediately close the endpoint.
    pub fn reset(&mut self) -> Result<TcpSegment, NetError> {
        let seg = self.make_seg(self.snd_nxt, TCP_RST | TCP_ACK, &[])?;
        self.state = TcpState::Closed;
        self.sent_queue.clear();
        self.ooo_queue.clear();
        self.rto_deadline_ms = None;
        self.in_recovery = false;
        self.dup_ack_count = 0;
        self.fin_received = false;
        Ok(seg)
    }

    pub fn delivered_bytes(&self) -> &[u8] {
        self.delivered.as_slice()
    }

    pub fn timer_history_ms(&self) -> &[u64] {
        self.timer_history_ms.as_slice()
    }

    fn make_seg(&self, seq: u32, flags: u8, data: &[u8]) -> Result<TcpSegment, NetError> {
        if data.len() > 128 {
            return Err(NetError::OversizedLength);
        }
        let mut payload = [0u8; 128];
        payload[..data.len()].copy_from_slice(data);
        Ok(TcpSegment {
            hdr: TcpHeader {
                src_port: self.local_port,
                dst_port: self.remote_port,
                seq,
                ack: self.rcv_nxt,
                flags,
                window: TCP_DEFAULT_WINDOW,
            },
            len: data.len(),
            payload,
        })
    }

    pub fn connect(
        &mut self,
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<TcpSegment, NetError> {
        if self.state != TcpState::Closed {
            return Err(NetError::InvalidTcpState);
        }
        let seq = self.snd_nxt;
        self.sent_queue
            .try_push(
                SentSeg {
                    seq,
                    len: 0,
                    flags: TCP_SYN,
                    payload: [0u8; 128],
                    sent_at_ms: now_ms,
                    acked: false,
                },
                budget,
            )
            .map_err(|_| NetError::OutOfMemory)?;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.state = TcpState::SynSent;
        self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        self.make_seg(seq, TCP_SYN, &[])
    }

    pub fn send_data(
        &mut self,
        data: &[u8],
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<TcpSegment, NetError> {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return Err(NetError::InvalidTcpState);
        }
        if data.is_empty() || data.len() > 128 {
            return Err(NetError::OversizedLength);
        }
        if self.cc_enabled && self.bytes_in_flight().saturating_add(data.len() as u32) > self.cwnd {
            return Err(NetError::CongestionWindowFull);
        }
        let seq = self.snd_nxt;
        let mut payload = [0u8; 128];
        payload[..data.len()].copy_from_slice(data);
        self.sent_queue
            .try_push(
                SentSeg {
                    seq,
                    len: data.len(),
                    flags: TCP_ACK | TCP_PSH,
                    payload,
                    sent_at_ms: now_ms,
                    acked: false,
                },
                budget,
            )
            .map_err(|_| NetError::OutOfMemory)?;
        self.snd_nxt = self.snd_nxt.wrapping_add(data.len() as u32);
        if self.rto_deadline_ms.is_none() {
            self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        }
        self.make_seg(seq, TCP_ACK | TCP_PSH, data)
    }

    pub fn close(&mut self, now_ms: u64, budget: &mut AllocBudget) -> Result<TcpSegment, NetError> {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return Err(NetError::InvalidTcpState);
        }
        let seq = self.snd_nxt;
        self.sent_queue
            .try_push(
                SentSeg {
                    seq,
                    len: 0,
                    flags: TCP_FIN | TCP_ACK,
                    payload: [0u8; 128],
                    sent_at_ms: now_ms,
                    acked: false,
                },
                budget,
            )
            .map_err(|_| NetError::OutOfMemory)?;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.state = if self.state == TcpState::CloseWait {
            TcpState::Closed
        } else {
            TcpState::FinWait1
        };
        if self.rto_deadline_ms.is_none() {
            self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        }
        self.make_seg(seq, TCP_FIN | TCP_ACK, &[])
    }

    fn oldest_unacked_segment(&self) -> Option<TcpSegment> {
        let s = self
            .sent_queue
            .as_slice()
            .iter()
            .find(|s| !s.acked)
            .copied()?;
        self.make_seg(s.seq, s.flags, &s.payload[..s.len]).ok()
    }

    /// Process an incoming ACK under RFC 6582 NewReno and RFC 5681 Slow Start / Congestion Avoidance.
    /// Returns an optional fast-retransmit segment when triggered by 3 duplicate ACKs or a partial ACK
    /// during Fast Recovery.
    fn process_ack(
        &mut self,
        header: TcpHeader,
        seg_len: usize,
        now_ms: u64,
    ) -> Option<TcpSegment> {
        let TcpHeader {
            ack, flags, window, ..
        } = header;
        if !seq_le(self.snd_una, ack) || !seq_le(ack, self.snd_nxt) {
            return None;
        }
        let unchanged = self.last_ack_window.replace(window) == Some(window);
        if ack != self.snd_una {
            let acked_bytes = ack.wrapping_sub(self.snd_una);
            let established_data = matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::CloseWait
            );
            self.snd_una = ack;
            let mut any_unacked = false;
            for i in 0..self.sent_queue.len() {
                let s = self.sent_queue.as_slice()[i];
                if !s.acked {
                    let seg_span = (s.len as u32) + u32::from((s.flags & (TCP_SYN | TCP_FIN)) != 0);
                    let seg_end = s.seq.wrapping_add(seg_span);
                    if seq_le(seg_end, self.snd_una) {
                        if let Some(sm) = self.sent_queue.get_mut(i) {
                            sm.acked = true;
                        }
                    } else {
                        any_unacked = true;
                    }
                }
            }
            if any_unacked {
                self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
            } else {
                self.rto_deadline_ms = None;
            }
            // Acknowledgement is cumulative, so what is done is a prefix.
            let sent = self.sent_queue.as_slice();
            let done = sent.iter().take_while(|s| s.acked).count();
            if done == sent.len() && sent.last().is_some_and(|s| s.flags & TCP_FIN != 0) {
                // No more writes or retries on this half. The peer's reply
                // can still need the pages that held the upload.
                self.sent_queue = FallibleVec::new();
            } else {
                self.sent_queue
                    .try_remove_range(0..done)
                    .expect("acked prefix length is bounded by sent_queue.len()");
            }

            if self.cc_enabled && established_data {
                if self.in_recovery {
                    // RFC 6582 §3.2: Full ACK exits Fast Recovery; Partial ACK stays in recovery
                    // and immediately retransmits the first unacknowledged segment.
                    if seq_le(self.recover_seq, ack) {
                        let deflated = self
                            .bytes_in_flight()
                            .max(self.mss)
                            .saturating_add(self.mss);
                        self.cwnd = self.ssthresh.min(deflated).max(self.mss);
                        self.in_recovery = false;
                        self.dup_ack_count = 0;
                    } else {
                        let bonus = if acked_bytes >= self.mss { self.mss } else { 0 };
                        self.cwnd = self
                            .cwnd
                            .saturating_sub(acked_bytes)
                            .saturating_add(bonus)
                            .max(self.mss);
                        if any_unacked {
                            self.fast_retransmit_count += 1;
                            return self.oldest_unacked_segment();
                        }
                    }
                } else {
                    self.dup_ack_count = 0;
                    if self.cwnd < self.ssthresh {
                        // RFC 5681 §3.1 Slow Start: increase cwnd by min(N, SMSS).
                        self.cwnd = self.cwnd.saturating_add(acked_bytes.min(self.mss));
                    } else {
                        // RFC 5681 §3.1 Congestion Avoidance: ~1 MSS per RTT.
                        let inc = ((self.mss as u64 * self.mss as u64) / self.cwnd.max(1) as u64)
                            .max(1) as u32;
                        self.cwnd = self.cwnd.saturating_add(inc);
                    }
                }
            }
            return None;
        }

        // Reopening the window on a later turn can acknowledge exactly
        // the same bytes. A window update is not a duplicate ACK.
        if self.cc_enabled
            && unchanged
            && seg_len == 0
            && (flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0
            && self.bytes_in_flight() > 0
        {
            self.dup_ack_count = self.dup_ack_count.saturating_add(1);
            if !self.in_recovery {
                if self.dup_ack_count == 3 && seq_le(self.recover_seq, self.snd_una) {
                    self.recover_seq = self.snd_nxt;
                    self.ssthresh = (self.bytes_in_flight() / 2).max(2 * self.mss);
                    self.cwnd = self.ssthresh.saturating_add(3 * self.mss);
                    self.in_recovery = true;
                    self.fast_retransmit_count += 1;
                    return self.oldest_unacked_segment();
                }
            } else {
                // Additional duplicate ACKs in Fast Recovery inflate cwnd by 1 SMSS.
                self.cwnd = self.cwnd.saturating_add(self.mss);
            }
        }
        None
    }

    fn receive_fin(&mut self) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.fin_received = true;
        self.state = match self.state {
            TcpState::FinWait1 => TcpState::Closed,
            _ => TcpState::CloseWait,
        };
        self.ooo_queue.clear();
    }

    /// Accept bytes starting at RCV.NXT and any queued data they make contiguous.
    fn receive_contiguous(
        &mut self,
        bytes: &[u8],
        end: Option<u32>,
        budget: &mut AllocBudget,
    ) -> Result<(), NetError> {
        // A larger retransmission can cover all the bytes of a queued
        // segment without its FIN. Locate the end before retiring duplicates
        // or delivering any bytes, regardless of the queue's arrival order.
        let fin = self
            .ooo_queue
            .as_slice()
            .iter()
            .filter_map(OooSeg::fin_seq)
            .chain(end)
            .min_by_key(|end| end.wrapping_sub(self.rcv_nxt));
        // Do not advance the acknowledgement or publish a partial slice
        // if the allocation is refused.
        let mut deliver = |next: u32, bytes: &[u8]| -> Result<u32, NetError> {
            let accepted = fin
                .and_then(|at| bytes.get(..at.wrapping_sub(next) as usize))
                .unwrap_or(bytes);
            let len = u32::try_from(accepted.len()).map_err(|_| NetError::OversizedLength)?;
            self.delivered
                .try_extend_from_slice(accepted, budget)
                .map_err(|_| NetError::OutOfMemory)?;
            Ok(next.wrapping_add(len))
        };
        self.rcv_nxt = deliver(self.rcv_nxt, bytes)?;
        while Some(self.rcv_nxt) != fin {
            let before = self.rcv_nxt;
            for seg in self.ooo_queue.as_slice() {
                // For a segment beyond a gap the wrapping distance is
                // larger than the entire payload.
                let skip = self.rcv_nxt.wrapping_sub(seg.seq) as usize;
                if skip < seg.len {
                    let tail = seg
                        .payload
                        .get(skip..seg.len)
                        .ok_or(NetError::OversizedLength)?;
                    self.rcv_nxt = deliver(self.rcv_nxt, tail)?;
                    if Some(self.rcv_nxt) == fin {
                        break;
                    }
                }
            }
            if before == self.rcv_nxt {
                break;
            }
        }
        if Some(self.rcv_nxt) == fin {
            self.receive_fin();
        } else {
            self.ooo_queue.retain(|s| seq_lt(self.rcv_nxt, s.seq));
        }
        Ok(())
    }

    /// Receive a wire-decoded TCP segment, advancing state, absorbing out-of-order payloads with
    /// zero duplicate delivery (`fos-5ep4`), and returning an optional reply segment!
    pub fn on_segment(
        &mut self,
        seg: &TcpSegment,
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpSegment>, NetError> {
        if seg.len > seg.payload.len() {
            return Err(NetError::OversizedLength);
        }
        let h = seg.hdr;
        match self.state {
            TcpState::Listen => {
                if (h.flags & TCP_SYN) != 0 && (h.flags & (TCP_ACK | TCP_RST)) == 0 {
                    let seq = self.snd_nxt;
                    self.sent_queue
                        .try_push(
                            SentSeg {
                                seq,
                                len: 0,
                                flags: TCP_SYN | TCP_ACK,
                                payload: [0u8; 128],
                                sent_at_ms: now_ms,
                                acked: false,
                            },
                            budget,
                        )
                        .map_err(|_| NetError::OutOfMemory)?;
                    self.rcv_nxt = h.seq.wrapping_add(1);
                    self.snd_nxt = self.snd_nxt.wrapping_add(1);
                    self.state = TcpState::SynReceived;
                    self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
                    return Ok(Some(self.make_seg(seq, TCP_SYN | TCP_ACK, &[])?));
                }
                Ok(None)
            }
            TcpState::SynSent => {
                if (h.flags & TCP_RST) != 0 {
                    if (h.flags & TCP_ACK) != 0 && h.ack == self.snd_nxt {
                        self.state = TcpState::Closed;
                        self.sent_queue.clear();
                        self.rto_deadline_ms = None;
                    }
                    return Ok(None);
                }
                if (h.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && h.ack == self.snd_nxt {
                    let _ = self.process_ack(h, seg.len, now_ms);
                    self.rcv_nxt = h.seq.wrapping_add(1);
                    self.state = TcpState::Established;
                    return Ok(Some(self.make_seg(self.snd_nxt, TCP_ACK, &[])?));
                }
                Ok(None)
            }
            TcpState::SynReceived => {
                if (h.flags & TCP_RST) != 0 {
                    if h.seq == self.rcv_nxt {
                        self.state = TcpState::Closed;
                        self.sent_queue.clear();
                        self.rto_deadline_ms = None;
                    }
                    return Ok(None);
                }
                if (h.flags & TCP_ACK) != 0 && h.ack == self.snd_nxt {
                    let _ = self.process_ack(h, seg.len, now_ms);
                    self.state = TcpState::Established;
                    if seg.len > 0 || (h.flags & TCP_FIN) != 0 {
                        return self.on_established_segment(seg, now_ms, budget);
                    }
                }
                Ok(None)
            }
            TcpState::Established | TcpState::FinWait1 | TcpState::CloseWait => {
                self.on_established_segment(seg, now_ms, budget)
            }
            TcpState::Closed => {
                if (h.flags & TCP_ACK) != 0 {
                    let _ = self.process_ack(h, seg.len, now_ms);
                }
                if self.fin_received
                    && (h.flags & TCP_RST) == 0
                    && ((h.flags & TCP_FIN) != 0 || seg.len > 0)
                    && seq_lt(h.seq, self.rcv_nxt)
                {
                    return Ok(Some(self.make_seg(self.snd_nxt, TCP_ACK, &[])?));
                }
                Ok(None)
            }
        }
    }

    fn on_established_segment(
        &mut self,
        seg: &TcpSegment,
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpSegment>, NetError> {
        let h = seg.hdr;
        // RFC 9293 §3.5.3 + RFC 5961 §3.2 RST validation:
        // - exact seq == rcv_nxt aborts immediately;
        // - in-window seq != rcv_nxt elicits a challenge ACK without aborting;
        // - out-of-window RST is dropped silently.
        if (h.flags & TCP_RST) != 0 {
            if h.seq == self.rcv_nxt {
                self.state = TcpState::Closed;
                self.sent_queue.clear();
                self.ooo_queue.clear();
                self.rto_deadline_ms = None;
                self.in_recovery = false;
                self.dup_ack_count = 0;
                self.fin_received = false;
                return Ok(None);
            }
            if seq_lt(self.rcv_nxt, h.seq)
                && seq_lt(
                    h.seq,
                    self.rcv_nxt.wrapping_add(u32::from(TCP_DEFAULT_WINDOW)),
                )
            {
                return Ok(Some(self.make_seg(self.snd_nxt, TCP_ACK, &[])?));
            }
            return Ok(None);
        }
        let mut fast_retx = None;
        if (h.flags & TCP_ACK) != 0 {
            fast_retx = self.process_ack(h, seg.len, now_ms);
        }
        let has_fin = (h.flags & TCP_FIN) != 0;
        let need_ack = seg.len > 0 || has_fin;
        let peer_fin_seen = matches!(self.state, TcpState::CloseWait | TcpState::Closed);
        // After the FIN, keep acknowledging retransmissions without
        // delivering any more bytes.
        if need_ack && !peer_fin_seen {
            let seg_end = h.seq.wrapping_add(seg.len as u32);
            if seq_le(seg_end, self.rcv_nxt) {
                // The bytes can be duplicates while the FIN is new.
                if has_fin && seg_end == self.rcv_nxt {
                    self.receive_fin();
                }
            } else if seq_le(h.seq, self.rcv_nxt) {
                let skip = self.rcv_nxt.wrapping_sub(h.seq) as usize;
                let tail = seg
                    .payload
                    .get(skip..seg.len)
                    .ok_or(NetError::OversizedLength)?;
                self.receive_contiguous(tail, has_fin.then_some(seg_end), budget)?;
            } else if let Some(pos) = self.ooo_queue.as_slice().iter().position(|o| {
                (o.seq == h.seq && o.len == seg.len) || (seg.len == 0 && o.fin_seq() == Some(h.seq))
            }) {
                // A repeat can add the FIN to a segment already waiting.
                if has_fin && let Some(queued) = self.ooo_queue.get_mut(pos) {
                    queued.fin = true;
                }
            } else if self.ooo_queue.len() < MAX_OOO_SEGMENTS {
                self.ooo_queue
                    .try_push(
                        OooSeg {
                            seq: h.seq,
                            len: seg.len,
                            payload: seg.payload,
                            fin: has_fin,
                        },
                        budget,
                    )
                    .map_err(|_| NetError::OutOfMemory)?;
            }
        }
        if let Some(mut retx) = fast_retx {
            retx.hdr.ack = self.rcv_nxt;
            return Ok(Some(retx));
        }
        if need_ack {
            return Ok(Some(self.make_seg(self.snd_nxt, TCP_ACK, &[])?));
        }
        Ok(None)
    }

    /// `fos-rfua` + `fos-gmu0o.10`: Advance virtual clock to `now_ms` — if RTO deadline expired
    /// with unacked data, retransmits the oldest unacknowledged segment (`snd_una`), collapses
    /// NewReno `cwnd` to `1 * MSS` with `ssthresh = max(FlightSize/2, 2*MSS)`, and records timer history!
    pub fn on_timer(
        &mut self,
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpSegment>, NetError> {
        let Some(deadline) = self.rto_deadline_ms else {
            return Ok(None);
        };
        if now_ms < deadline {
            return Ok(None);
        }
        let oldest = self
            .sent_queue
            .as_slice()
            .iter()
            .find(|s| !s.acked)
            .copied();
        let Some(s) = oldest else {
            self.rto_deadline_ms = None;
            return Ok(None);
        };
        self.timer_history_ms
            .try_push(now_ms, budget)
            .map_err(|_| NetError::OutOfMemory)?;
        self.retransmit_count += 1;
        if self.cc_enabled {
            self.ssthresh = (self.bytes_in_flight() / 2).max(2 * self.mss);
            self.cwnd = self.mss;
            self.in_recovery = false;
            self.dup_ack_count = 0;
            self.recover_seq = self.snd_nxt;
        }
        // RFC 6298 exponential backoff bounded to 60s.
        self.rto_ms = (self.rto_ms * 2).min(60_000);
        self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        self.make_seg(s.seq, s.flags, &s.payload[..s.len]).map(Some)
    }
}

// ============================================================================
// 6. L2 Ethernet+IPv4+TCP Client Exchange & HTTP/1.0 Retrieval (`NET.01` + `DRV.04`)
// ============================================================================

/// Maximum standard Ethernet II frame size (without FCS).
pub const MAX_ETH_FRAME_BYTES: usize = 1514;

/// L2/L3/L4 link endpoints for a guest NIC TCP connection (e.g. QEMU SLIRP via `virtio-net`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2LinkConfig {
    pub local_mac: [u8; 6],
    pub gateway_mac: [u8; 6],
    pub local_ip: [u8; 4],
    pub remote_ip: [u8; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub seed: u64,
}

/// Encode a complete Ethernet II + IPv4 + TCP frame directly into `out` (zero large stack buffers,
/// protecting the aarch64 EDK2 128 KiB boot stack).
#[allow(clippy::too_many_arguments)]
pub fn encode_tcp_eth_frame(
    local_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ip_ident: u16,
    hdr: TcpHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let tcp_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
    if out.len() < tcp_off {
        return Err(NetError::BufferFull);
    }
    let tcp_len = encode_tcp_ipv4(src_ip, dst_ip, hdr, payload, &mut out[tcp_off..])?;
    let ip_total = IPV4_MIN_HEADER_LEN
        .checked_add(tcp_len)
        .ok_or(NetError::OversizedLength)?;
    if ip_total > u16::MAX as usize {
        return Err(NetError::BufferFull);
    }
    let ip_hdr = &mut out[ETH_HEADER_LEN..tcp_off];
    ip_hdr[0] = 0x45;
    ip_hdr[1] = 0;
    ip_hdr[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&ip_ident.to_be_bytes());
    ip_hdr[6..8].copy_from_slice(&0u16.to_be_bytes());
    ip_hdr[8] = 64;
    ip_hdr[9] = PROTO_TCP;
    ip_hdr[10..12].copy_from_slice(&[0, 0]);
    ip_hdr[12..16].copy_from_slice(&src_ip);
    ip_hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&local_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    Ok(ETH_HEADER_LEN + ip_total)
}

/// Decode and validate a complete Ethernet II + IPv4 + TCP frame from raw NIC RX.
/// Rejects wrong EtherType, non-TCP IPv4, bad IPv4 header checksum, or bad TCP checksum!
pub fn decode_tcp_eth_frame(
    frame: &[u8],
) -> Result<(EthHeader, Ipv4Header, TcpHeader, &[u8]), NetError> {
    let (eth, l3) = decode_eth(frame)?;
    if eth.ethertype != ETHERTYPE_IPV4 {
        return Err(NetError::UnsupportedEtherType);
    }
    let (ip, l4) = decode_ipv4(l3)?;
    if ip.protocol != PROTO_TCP || ip.more_fragments || ip.frag_offset_bytes != 0 {
        return Err(NetError::InvalidIpHeader);
    }
    let (tcp, payload) = decode_tcp_ipv4(ip.src, ip.dst, l4)?;
    Ok((eth, ip, tcp, payload))
}

/// Result of a completed `no_std` L2 TCP request/response exchange.
pub struct TcpL2ExchangeReport {
    pub response: FallibleVec<u8>,
    pub frames_sent: u32,
    pub frames_received: u32,
    pub retransmits: u32,
    pub peer_closed: bool,
}

/// Feed an arbitrarily-sized inbound TCP segment (up to Ethernet MTU) into `TcpEndpoint`
/// in 128-byte slices while preserving exact RFC 9293 sequence numbers and FIN placement!
fn ingest_large_tcp_payload(
    ep: &mut TcpEndpoint,
    hdr: TcpHeader,
    payload: &[u8],
    now_ms: u64,
    budget: &mut AllocBudget,
) -> Result<Option<TcpSegment>, NetError> {
    if payload.is_empty() {
        let seg = TcpSegment {
            hdr,
            len: 0,
            payload: [0u8; 128],
        };
        return ep.on_segment(&seg, now_ms, budget);
    }
    let mut offset = 0usize;
    let mut last_reply: Option<TcpSegment> = None;
    while offset < payload.len() {
        let end = (offset + 128).min(payload.len());
        let is_last = end == payload.len();
        let chunk = &payload[offset..end];
        let mut buf = [0u8; 128];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut chunk_flags = if is_last {
            hdr.flags
        } else {
            hdr.flags & !TCP_FIN
        };
        if offset > 0 {
            chunk_flags &= !TCP_SYN;
        }
        let seg = TcpSegment {
            hdr: TcpHeader {
                seq: hdr.seq.wrapping_add(offset as u32),
                flags: chunk_flags,
                ..hdr
            },
            len: chunk.len(),
            payload: buf,
        };
        if let Some(reply) = ep.on_segment(&seg, now_ms, budget)? {
            last_reply = Some(reply);
        }
        offset = end;
    }
    Ok(last_reply)
}

/// Drive a full RFC 9293 L2 Ethernet+IPv4+TCP client exchange (SYN/SYN-ACK/ACK, chunked
/// request transmission, response reassembly, and clean FIN teardown) over any raw NIC
/// frame transport callback `transport(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError>`.
pub fn tcp_l2_request_response<F>(
    cfg: L2LinkConfig,
    request: &[u8],
    expected_min_response: usize,
    max_steps: usize,
    mut transport: F,
    budget: &mut AllocBudget,
) -> Result<TcpL2ExchangeReport, NetError>
where
    F: FnMut(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError>,
{
    let mut ep = TcpEndpoint::new(
        cfg.seed,
        cfg.local_ip,
        cfg.local_port,
        cfg.remote_ip,
        cfg.remote_port,
        false,
    );
    let mut ip_ident = 1u16;
    let mut frames_sent = 0u32;
    let mut frames_received = 0u32;
    // Allocate frame scratch on the heap (charging `budget`) so UEFI/aarch64 stays well under
    // its 128 KiB stack ceiling (`fos-m65l`).
    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut tx_frame = alloc::vec::Vec::new();
    tx_frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    tx_frame.resize(MAX_ETH_FRAME_BYTES, 0);

    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut rx_frame = alloc::vec::Vec::new();
    rx_frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    rx_frame.resize(MAX_ETH_FRAME_BYTES, 0);

    let mut pending_tx: Option<TcpSegment> = Some(ep.connect(0, budget)?);
    let mut req_sent_offset = 0usize;
    let mut fin_sent = false;

    for step in 0..max_steps {
        let now_ms = (step as u64) * 50;

        // If established and we have unsent request bytes (and no pending control reply),
        // emit the next <=128-byte TCP data segment!
        if pending_tx.is_none()
            && ep.state == TcpState::Established
            && req_sent_offset < request.len()
            && ep.cwnd_available() > 0
        {
            let chunk_len = ep.cwnd_available().min(128);
            let end = (req_sent_offset + chunk_len).min(request.len());
            let seg = ep.send_data(&request[req_sent_offset..end], now_ms, budget)?;
            req_sent_offset = end;
            pending_tx = Some(seg);
        }

        // If we received the desired response (or peer closed), initiate clean FIN close!
        if pending_tx.is_none()
            && !fin_sent
            && req_sent_offset == request.len()
            && ((expected_min_response > 0 && ep.delivered_bytes().len() >= expected_min_response)
                || ep.state == TcpState::CloseWait)
            && matches!(ep.state, TcpState::Established | TcpState::CloseWait)
        {
            pending_tx = Some(ep.close(now_ms, budget)?);
            fin_sent = true;
        }

        let maybe_rx = if let Some(seg) = pending_tx.take() {
            let n = encode_tcp_eth_frame(
                cfg.local_mac,
                cfg.gateway_mac,
                cfg.local_ip,
                cfg.remote_ip,
                ip_ident,
                seg.hdr,
                seg.payload_slice(),
                tx_frame.as_mut_slice(),
            )?;
            ip_ident = ip_ident.wrapping_add(1);
            frames_sent += 1;
            transport(Some(&tx_frame.as_slice()[..n]), rx_frame.as_mut_slice())?
        } else {
            transport(None, rx_frame.as_mut_slice())?
        };

        if let Some(rx_len) = maybe_rx
            && rx_len <= rx_frame.len()
            && let Ok((_eth, ip, tcp, payload)) =
                decode_tcp_eth_frame(&rx_frame.as_slice()[..rx_len])
            && ip.src == cfg.remote_ip
            && ip.dst == cfg.local_ip
            && tcp.src_port == cfg.remote_port
            && tcp.dst_port == cfg.local_port
        {
            frames_received += 1;
            if (tcp.flags & TCP_RST) != 0 {
                if rst_acceptable(&ep, tcp) {
                    return Err(NetError::InvalidTcpState);
                }
            } else if let Some(reply) =
                ingest_large_tcp_payload(&mut ep, tcp, payload, now_ms, budget)?
            {
                pending_tx = Some(reply);
            }
        } else if pending_tx.is_none()
            && let Some(retx) = ep.on_timer(now_ms, budget)?
        {
            pending_tx = Some(retx);
        }

        if ep.state == TcpState::Closed
            && pending_tx.is_none()
            && req_sent_offset == request.len()
            && (expected_min_response == 0 || ep.delivered_bytes().len() >= expected_min_response)
        {
            break;
        }
    }

    if ep.state != TcpState::Closed
        && !(fin_sent && ep.delivered_bytes().len() >= expected_min_response)
    {
        return Err(NetError::InvalidTcpState);
    }

    let mut response = FallibleVec::try_with_capacity(ep.delivered_bytes().len(), budget)
        .map_err(|_| NetError::OutOfMemory)?;
    response
        .try_extend_from_slice(ep.delivered_bytes(), budget)
        .map_err(|_| NetError::OutOfMemory)?;
    Ok(TcpL2ExchangeReport {
        response,
        frames_sent,
        frames_received,
        retransmits: ep.retransmit_count,
        peer_closed: ep.state == TcpState::Closed,
    })
}

/// The bytes a [`TcpStream`] holds for a program that has not read them.
pub const STREAM_WINDOW: usize = 16 * 1024;
/// Duration of one idle step in standalone packet scripts.
pub const STREAM_STEP_MS: u64 = 50;
/// The first retransmission timeout, and the one after any progress.
const STREAM_RTO_MS: u64 = 200;
/// The longest pause before an open connection sends again what has no acknowledgement.
const STREAM_RTO_MAX_MS: u64 = 3_200;
/// Quiet steps before a byte is sent to ask whether a closed window opened.
const STREAM_PROBE_STEPS: u32 = 4;
/// Steps that take in what was under way when a call closes the window.
const STREAM_DRAIN_STEPS: u32 = 64;
/// So many more steps than its patience a call waits for a peer that keeps it busy.
const STREAM_BUSY_STEPS: u32 = 64;

/// The receive allowance for the whole turn, independent of any one
/// descriptor the driver is asked to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamPoll {
    /// Only use queued segments. The card may still transmit.
    None,
    /// Another process can run. Inspect at most one descriptor.
    Once,
    /// Search one bounded batch of ready descriptors for this socket.
    Ready,
    /// One bounded wait, then only nonblocking reads.
    Wait,
}

/// The caller samples the clock and the runnable set together. The TCP
/// core never reads a clock or infers elapsed time from card activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTurn {
    pub now_ms: u64,
    pub receive: StreamPoll,
    /// The caller's patience across turns of a handshake or outstanding write.
    pub patience_ms: u64,
}

impl StreamTurn {
    /// A second operation in this turn may still send and use its inbox.
    /// Only an otherwise idle machine may also look at the card again.
    #[must_use]
    pub fn after_look(self) -> Self {
        Self {
            receive: match self.receive {
                StreamPoll::Wait | StreamPoll::Ready => StreamPoll::Ready,
                StreamPoll::Once | StreamPoll::None => StreamPoll::None,
            },
            ..self
        }
    }

    /// Limit the whole call, including searches for a matching segment,
    /// not each trip into the card. Sending consumes no receive descriptor.
    fn limit<F>(
        self,
        mut card: F,
    ) -> impl FnMut(Option<&[u8]>, &mut [u8], Receive, usize) -> CardResult
    where
        F: FnMut(Option<&[u8]>, &mut [u8], Receive) -> CardResult,
    {
        let mut looked = false;
        let mut waited = false;
        let mut quiet = false;
        move |tx, rx, how, index| {
            let how = match how {
                Receive::None => Receive::None,
                _ if quiet || self.receive == StreamPoll::None => Receive::None,
                _ if self.receive == StreamPoll::Once && looked => Receive::None,
                // Index zero begins a new search, including the final drain.
                _ if self.receive == StreamPoll::Ready && looked && index == 0 => Receive::None,
                Receive::Wait if self.receive == StreamPoll::Wait && !waited => Receive::Wait,
                _ => Receive::Look,
            };
            if how == Receive::None {
                if tx.is_some() {
                    card(tx, rx, how)?;
                }
                return Ok(None);
            }
            looked = true;
            waited |= how == Receive::Wait;
            let got = card(tx, rx, how)?;
            // A bounded wait that found nothing ends this search. Still
            // send the final window update, but leave anything arriving
            // after the wait on the shared card for the next turn.
            quiet = how == Receive::Wait && got.is_none();
            Ok(got)
        }
    }
}

#[derive(Clone, Copy)]
enum StreamLimit {
    Steps(u32),
    Turn,
}

/// What [`TcpStream::run`] is to get done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamCall<'a> {
    /// Begin the handshake, or go on with it, until it is complete.
    Connect,
    /// Have the peer acknowledge these bytes, and what was sent before them.
    Send(&'a [u8]),
    /// Have something to read, or the peer's end of the stream.
    Receive,
    /// Have the peer's leave to send more.
    Room,
    /// Have the peer acknowledge that no more bytes follow.
    Finish,
    /// The last file reference is gone. Send or retry the end without
    /// inviting the peer to send anything else.
    Close,
    /// Tell the peer that the connection is gone, and with it what it said and
    /// nobody read (RFC 1122 §4.2.2.13). No answer is waited for. One that was
    /// asked and has not answered yet is told nothing (RFC 9293 §3.10.5).
    Reset,
}

/// Why a [`TcpStream::run`] ended without doing its call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// The peer answered the handshake with a reset.
    Refused,
    /// The peer reset the connection.
    Reset,
    /// The call is not done after as long as the caller would wait.
    TimedOut,
    Net(NetError),
}

impl From<NetError> for StreamError {
    fn from(error: NetError) -> Self {
        Self::Net(error)
    }
}

/// One connection. Between calls its receive window closes. On a shared
/// card, packets already in flight can wait in its [`TcpInbox`] while
/// another socket uses the card. [`Self::run_shared`] measures patience
/// by elapsed time. Only standalone scripts use [`Self::quiet`] to
/// count steps.
pub struct TcpStream {
    link: L2LinkConfig,
    /// Present only for a socket on a shared receive queue.
    inbox: Option<TcpInbox>,
    ep: TcpEndpoint,
    ip_ident: u16,
    /// Caller time for a shared connection, scripted time otherwise.
    now_ms: u64,
    /// Present while a timed call needs a response from the peer.
    silent_since_ms: Option<u64>,
    /// Earliest next probe of a closed send window in a timed call.
    probe_after_ms: Option<u64>,
    /// The sequence number after the last the peer has room for.
    send_edge: u32,
    /// What [`Self::quiet`] says.
    quiet: u32,
    /// The answer to a peer who asked for this connection, until it is sent.
    answer: Option<TcpSegment>,
    /// The reset that the peer is owed, until it is sent.
    refusal: Option<TcpSegment>,
    started: bool,
    finished: bool,
    /// What [`Self::hear_no_more`] says.
    deaf: bool,
    reset: bool,
}

impl TcpStream {
    /// A connection over `link`, for [`StreamCall::Connect`] to open.
    pub fn new(link: L2LinkConfig) -> Self {
        let ep = TcpEndpoint::new(
            link.seed,
            link.local_ip,
            link.local_port,
            link.remote_ip,
            link.remote_port,
            false,
        );
        Self {
            link,
            inbox: None,
            send_edge: ep.snd_nxt,
            ep,
            ip_ident: 1,
            now_ms: 0,
            silent_since_ms: None,
            probe_after_ms: None,
            quiet: 0,
            answer: None,
            refusal: None,
            started: false,
            finished: false,
            deaf: false,
            reset: false,
        }
    }

    /// The connection for which the peer asks in `frame`, if it asks for one to
    /// `port` of the machine with the addresses `own`. The peer has no answer
    /// yet: [`StreamCall::Connect`] sends it and completes the handshake.
    fn asked_for(
        frame: &[u8],
        own: ([u8; 6], [u8; 4]),
        port: u16,
        seed: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<Self>, NetError> {
        let Ok((eth, ip, hdr, _)) = decode_tcp_eth_frame(frame) else {
            return Ok(None);
        };
        let asks = hdr.flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN) == TCP_SYN;
        if !asks || ip.dst != own.1 || hdr.dst_port != port {
            return Ok(None);
        }
        Self::from_request(own, eth.src, ip.src, hdr, seed, budget).map(Some)
    }

    fn from_request(
        own: ([u8; 6], [u8; 4]),
        gateway_mac: [u8; 6],
        remote_ip: [u8; 4],
        hdr: TcpHeader,
        seed: u64,
        budget: &mut AllocBudget,
    ) -> Result<Self, NetError> {
        let mut stream = Self::new(L2LinkConfig {
            local_mac: own.0,
            gateway_mac,
            local_ip: own.1,
            remote_ip,
            local_port: hdr.dst_port,
            remote_port: hdr.src_port,
            seed,
        });
        stream.ep.state = TcpState::Listen;
        let hello = TcpSegment {
            hdr,
            len: 0,
            payload: [0; 128],
        };
        stream.answer = stream.ep.on_segment(&hello, 0, budget)?;
        stream.started = true;
        Ok(stream)
    }

    pub const fn link(&self) -> &L2LinkConfig {
        &self.link
    }

    /// The place to check for frames routed during another socket's turn.
    pub const fn inbox(&self) -> Option<TcpInbox> {
        self.inbox
    }

    /// Next expected sequence, including the peer's SYN and FIN. A read
    /// changes the receive window but cannot create a new arrival.
    pub const fn received(&self) -> u32 {
        self.ep.rcv_nxt
    }

    /// Reserve this four-tuple before any part of the handshake goes out.
    pub fn register(
        &mut self,
        table: &mut TcpTable,
        budget: &mut AllocBudget,
    ) -> Result<(), NetError> {
        if self.inbox.is_some() {
            return Err(NetError::InvalidTcpState);
        }
        let local = (self.link.local_ip, self.link.local_port);
        let peer = (self.link.remote_ip, self.link.remote_port);
        self.inbox = Some(table.bind(local, Some(peer), budget)?);
        Ok(())
    }

    /// Stop routing to this connection, including on a failed handshake.
    pub fn unregister(&mut self, table: &mut TcpTable) {
        if let Some(id) = self.inbox.take() {
            table.close(id);
        }
    }

    /// Whether the handshake has begun and is not complete.
    pub fn opening(&self) -> bool {
        matches!(self.ep.state, TcpState::SynSent | TcpState::SynReceived)
    }

    /// The quiet steps since the last frame of the peer, over all calls. In the
    /// handshake these are the steps since it last went on, whatever the peer has
    /// sent. A [`StreamCall::Receive`] adds none, as a peer may have nothing to
    /// say.
    pub const fn quiet(&self) -> u32 {
        self.quiet
    }

    /// Whether the peer lets this end send more.
    pub fn takes_more(&self) -> bool {
        !self.opening() && seq_lt(self.ep.snd_nxt, self.send_edge) && self.cwnd_room() > 0
    }

    /// The next bytes of the stream, for [`Self::consume`] to give up.
    pub fn ready(&self) -> &[u8] {
        self.ep.delivered.as_slice()
    }

    /// Drop the first `n` of the bytes that are ready.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.readable());
        self.ep
            .delivered
            .try_remove_range(0..n)
            .expect("clamped byte count is bounded by delivered.len()");
    }

    fn readable(&self) -> usize {
        self.ep.delivered.len()
    }

    /// Whether the peer has said that no more bytes follow.
    pub fn ended(&self) -> bool {
        self.started && matches!(self.ep.state, TcpState::CloseWait | TcpState::Closed)
    }

    /// Whether nothing follows what is ready to read.
    pub fn at_end(&self) -> bool {
        self.reset || self.ended()
    }

    /// Whether the peer reset the connection, or this side has abandoned it.
    pub const fn was_reset(&self) -> bool {
        self.reset
    }

    /// Give the connection up without a word to the peer: nothing leaves on it any more. What
    /// is ready can still be read.
    pub const fn abandon(&mut self) {
        self.reset = true;
    }

    /// Nobody reads any more. Once this end has finished too, new bytes of the
    /// peer have no one to go to, and are answered with a reset
    /// (RFC 9293 §3.10.7.1, RFC 1122 §4.2.2.13).
    pub const fn hear_no_more(&mut self) {
        self.deaf = true;
    }

    /// The room left for the peer's bytes. It shrinks only as they arrive, so
    /// a peer never loses room that it was told of.
    fn room(&self) -> usize {
        STREAM_WINDOW.saturating_sub(self.readable())
    }

    /// Whether something was sent that the peer has not acknowledged.
    pub fn unacknowledged(&self) -> bool {
        self.ep.snd_una != self.ep.snd_nxt
    }

    /// The FIN takes one sequence number after the last byte. Only a cumulative
    /// acknowledgement through that number completes our half of the close.
    pub fn finish_acknowledged(&self) -> bool {
        self.finished && !self.reset && !self.unacknowledged()
    }

    /// Earliest timer the caller must service while an end is outstanding.
    pub const fn retransmit_at_ms(&self) -> Option<u64> {
        self.ep.rto_deadline_ms
    }

    /// Do `call` over `transport`, and return the bytes of a `Send` that went
    /// out. It ends with [`StreamError::TimedOut`] after `patience` steps in a
    /// row without progress, and a little later whatever the peer does.
    ///
    /// If some bytes went out, it returns how many, also if something failed
    /// after that, which the next call meets again. Those bytes are the
    /// stream's from then on: it sends them again if they are lost, and a
    /// `Send` of the rest also waits for them.
    ///
    /// `transport` sends a frame, if given one, and returns the length of a
    /// frame it received, if one came. Its flag says whether to wait for one,
    /// or only to look.
    pub fn run<F>(
        &mut self,
        call: StreamCall<'_>,
        patience: u32,
        mut transport: F,
        budget: &mut AllocBudget,
    ) -> Result<usize, StreamError>
    where
        F: FnMut(Option<&[u8]>, &mut [u8], bool) -> Result<Option<usize>, NetError>,
    {
        self.drive(
            call,
            StreamLimit::Steps(patience),
            |tx, rx, how, _| {
                Ok(transport(tx, rx, how == Receive::Wait)?
                    .filter(|&n| n <= rx.len())
                    .map(StreamInput::Raw))
            },
            budget,
        )
    }

    /// Run one turn after [`Self::register`]. Every received frame goes to
    /// its owner, including during the final zero-window drain. A pending
    /// call returns the bytes sent so far, possibly zero. Only elapsed
    /// silence can return [`StreamError::TimedOut`].
    pub fn run_shared<F>(
        &mut self,
        call: StreamCall<'_>,
        turn: StreamTurn,
        sockets: &mut SocketRx<'_>,
        transport: F,
        budget: &mut AllocBudget,
    ) -> Result<usize, StreamError>
    where
        F: FnMut(Option<&[u8]>, &mut [u8], Receive) -> CardResult,
    {
        let id = self.inbox.ok_or(NetError::NoMatchingFlow)?;
        let receiver = sockets.tcp.receiver(id)?;
        if sockets.own != (self.link.local_mac, self.link.local_ip)
            || receiver.local != (self.link.local_ip, self.link.local_port)
            || receiver.peer != Some((self.link.remote_ip, self.link.remote_port))
        {
            return Err(NetError::NoMatchingFlow.into());
        }
        if turn.now_ms < self.now_ms {
            return Err(NetError::InvalidTcpState.into());
        }
        self.now_ms = turn.now_ms;
        if call != StreamCall::Reset && (call != StreamCall::Receive || self.unacknowledged()) {
            let since = *self.silent_since_ms.get_or_insert(self.now_ms);
            if self.now_ms.saturating_sub(since) >= turn.patience_ms {
                self.abandon();
                return Err(StreamError::TimedOut);
            }
        }
        self.probe_after_ms
            .get_or_insert(self.now_ms.saturating_add(STREAM_RTO_MS));
        let mut transport = turn.limit(transport);
        let result = self.drive(
            call,
            StreamLimit::Turn,
            |tx, rx, how, budget| sockets.step(id, tx, rx, how, &mut transport, budget),
            budget,
        );
        if result.is_ok() && !self.opening() && !self.unacknowledged() {
            self.silent_since_ms = None;
            self.probe_after_ms = None;
        }
        match result {
            Err(StreamError::TimedOut) => Ok(0),
            other => other,
        }
    }

    fn drive<F>(
        &mut self,
        call: StreamCall<'_>,
        limit: StreamLimit,
        transport: F,
        budget: &mut AllocBudget,
    ) -> Result<usize, StreamError>
    where
        F: FnMut(
            Option<&[u8]>,
            &mut [u8],
            Receive,
            &mut AllocBudget,
        ) -> Result<Option<StreamInput>, NetError>,
    {
        let mut sent = 0;
        match self.run_on(call, limit, &mut sent, transport, budget) {
            Err(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    /// [`Self::run`], with the bytes that went out in `sent` however it ends.
    fn run_on<F>(
        &mut self,
        call: StreamCall<'_>,
        limit: StreamLimit,
        sent: &mut usize,
        mut transport: F,
        budget: &mut AllocBudget,
    ) -> Result<(), StreamError>
    where
        F: FnMut(
            Option<&[u8]>,
            &mut [u8],
            Receive,
            &mut AllocBudget,
        ) -> Result<Option<StreamInput>, NetError>,
    {
        if self.reset {
            return Err(StreamError::Reset);
        }
        let opens = !self.started || self.opening();
        let fits = match call {
            StreamCall::Connect => opens,
            StreamCall::Reset => self.started,
            _ => !opens,
        };
        if !fits {
            return Err(NetError::InvalidTcpState.into());
        }
        let mut tx = frame_buffer(budget)?;
        let mut rx = frame_buffer(budget)?;
        if call == StreamCall::Reset {
            self.reset = true;
            if self.ep.state != TcpState::SynSent {
                let last = self.ep.make_seg(self.ep.snd_nxt, TCP_RST | TCP_ACK, &[])?;
                let n = self.encode(last, 0, &mut tx)?;
                transport(Some(&tx[..n]), &mut rx, Receive::None, budget)?;
            }
            return Ok(());
        }
        let patience = match limit {
            StreamLimit::Steps(steps) => steps,
            StreamLimit::Turn => 1,
        };
        // SHUT_RDWR also sets deaf, but the descriptor still exists and
        // a peer waiting for our FIN can still learn that its reply was lost.
        let last_close = call == StreamCall::Close;
        if last_close {
            self.hear_no_more();
        }
        let finish = last_close || call == StreamCall::Finish;
        // The caller has already sent the end. Read a possible ACK
        // before retransmitting, even on the exact timer boundary.
        let ending = matches!(limit, StreamLimit::Turn) && self.finished && finish;
        let mut idle = 0u32;
        // The steps that waited for the peer, with progress or without, and all those of an end.
        let mut waited = 0u32;
        let mut reply = if !self.started {
            let syn = self.ep.connect(self.now_ms, budget)?;
            self.started = true;
            Some(syn)
        } else if self.answer.is_some() {
            self.ep.rto_deadline_ms = Some(self.now_ms.saturating_add(self.ep.rto_ms));
            self.answer.take()
        } else if ending || self.may_send(call, *sent) {
            // First hear what the peer has said since, before anything new goes out.
            None
        } else {
            // What is due by now, so that also a call of one step sends again what was lost.
            self.next_segment(call, sent, idle, budget)?
        };
        if reply.is_none() && !self.opening() && !ending && !last_close {
            // There is room again.
            reply = Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?);
        }
        // The length of a frame that is in `tx` already.
        let mut raw = 0usize;
        let result = loop {
            let done = match call {
                StreamCall::Connect => !self.opening(),
                StreamCall::Send(data) => *sent == data.len() && !self.unacknowledged(),
                StreamCall::Receive => {
                    self.at_end() || self.room() == 0 || (self.readable() > 0 && idle > 0)
                }
                StreamCall::Room => self.takes_more(),
                StreamCall::Finish | StreamCall::Close => self.finish_acknowledged(),
                StreamCall::Reset => self.reset,
            };
            if done && raw == 0 {
                break Ok(());
            }
            if idle >= patience || waited >= patience.saturating_add(STREAM_BUSY_STEPS) {
                // A read has enough with less than there is room for.
                break if call == StreamCall::Receive && self.readable() > 0 {
                    Ok(())
                } else {
                    Err(StreamError::TimedOut)
                };
            }
            if raw == 0 {
                // The end follows what the peer has said by now, not what it goes on to say. It
                // acknowledges all of that, so the answer to the last frame is not missed.
                let ends = !self.finished && waited >= STREAM_BUSY_STEPS;
                // Look for bytes already in flight even when there is no
                // opening window update to carry on that first look.
                let look_first = last_close && !self.finished && waited == 0;
                if (reply.is_none() && !ending && !look_first) || (finish && ends) {
                    reply = self.next_segment(call, sent, idle, budget)?;
                }
                if let Some(segment) = reply.take() {
                    let room = if last_close { 0 } else { self.room() };
                    raw = self.encode(segment, room, &mut tx)?;
                }
            }
            // Only look for an answer while there is more to send.
            let wait = !self.may_send(call, *sent);
            waited += u32::from(wait || finish);
            let frame = (raw > 0).then(|| &tx[..raw]);
            let how = if wait { Receive::Wait } else { Receive::Look };
            let got = transport(frame, &mut rx, how, budget)?;
            raw = 0;
            let Some(input) = got else {
                if wait {
                    idle += 1;
                    if matches!(limit, StreamLimit::Steps(_)) {
                        self.quiet = self
                            .quiet
                            .saturating_add(u32::from(call != StreamCall::Receive));
                        self.now_ms = self.now_ms.saturating_add(STREAM_STEP_MS);
                    }
                }
                continue;
            };
            let before = (self.ep.state, self.ep.snd_una, self.ep.rcv_nxt);
            let could_send = self.may_send(call, *sent);
            if let StreamInput::Raw(n) = &input
                && let Some(n) = maybe_reply_arp_frame(
                    self.link.local_mac,
                    self.link.local_ip,
                    &rx[..*n],
                    &mut tx,
                )?
            {
                raw = n;
            } else {
                match self.on_frame(input, &rx, budget) {
                    Ok(answer) => reply = answer,
                    // What came before the reset still did (never swallow OOM!).
                    Err(StreamError::Reset)
                        if call == StreamCall::Receive && self.readable() > 0 =>
                    {
                        break Ok(());
                    }
                    Err(error) => break Err(error),
                }
            }
            if before.0 != self.ep.state {
                self.quiet = 0;
            }
            // Leave to send is progress too: a peer that waits in turns takes it back with the last
            // frame of each.
            if before != (self.ep.state, self.ep.snd_una, self.ep.rcv_nxt)
                || (!could_send && self.may_send(call, *sent))
            {
                idle = 0;
            } else if wait || raw > 0 || reply.is_some() {
                idle += 1;
                if matches!(limit, StreamLimit::Steps(_)) {
                    self.now_ms = self.now_ms.saturating_add(STREAM_STEP_MS);
                }
            }
            // Else the call has more to send, and that goes out next.
        };
        // Close this connection's window until its next call. Acknowledge
        // what came and drain only within this turn's receive allowance.
        // Do not defer an end because other frames kept it back. The
        // caller may never come again.
        let ends = finish && !self.finished && !self.reset;
        if ending
            && !self.reset
            && self.unacknowledged()
            && let Some(segment) = self.again(budget)?
        {
            let n = self.encode(segment, 0, &mut tx)?;
            transport(Some(&tx[..n]), &mut rx, Receive::None, budget)?;
        }
        if !self.opening() && (ends || reply.is_some() || (!ending && !self.at_end())) {
            let mut last = if ends {
                self.next_segment(call, sent, idle, budget)?
            } else if last_close && reply.is_none() {
                // The FIN already advertised zero. Still drain any answer.
                None
            } else {
                Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?)
            };
            for _ in 0..STREAM_DRAIN_STEPS {
                let n = match last.take() {
                    Some(segment) => self.encode(segment, 0, &mut tx)?,
                    None => 0,
                };
                let got = transport((n > 0).then(|| &tx[..n]), &mut rx, Receive::Look, budget)?;
                let Some(input) = got else {
                    break;
                };
                last = match self.on_frame(input, &rx, budget) {
                    Ok(answer) => answer,
                    // A reset is remembered, and the next call reports it.
                    Err(StreamError::Reset) => break,
                    Err(error) => return Err(error),
                };
            }
        }
        if let Some(refusal) = self.refusal.take() {
            let n = self.encode(refusal, 0, &mut tx)?;
            transport(Some(&tx[..n]), &mut rx, Receive::None, budget)?;
        }
        result
    }

    /// Remaining congestion-window headroom in bytes (RFC 5681 / RFC 6582).
    fn cwnd_room(&self) -> usize {
        self.ep.cwnd_available()
    }

    /// Whether `call` has more that can go out now.
    fn may_send(&self, call: StreamCall<'_>, sent: usize) -> bool {
        match call {
            StreamCall::Send(data) => sent < data.len() && self.takes_more(),
            StreamCall::Finish | StreamCall::Close => !self.finished,
            StreamCall::Connect | StreamCall::Receive | StreamCall::Room | StreamCall::Reset => {
                false
            }
        }
    }

    /// What was sent and is due to be sent again by now. A peer that is there but has no room answers
    /// this too, so on an open connection the pauses do not grow to where a caller would take it
    /// for gone.
    fn again(&mut self, budget: &mut AllocBudget) -> Result<Option<TcpSegment>, NetError> {
        let due = self.ep.on_timer(self.now_ms, budget)?;
        if due.is_some() && !self.opening() && self.ep.rto_ms > STREAM_RTO_MAX_MS {
            self.ep.rto_ms = STREAM_RTO_MAX_MS;
            self.ep.rto_deadline_ms = Some(self.now_ms.saturating_add(STREAM_RTO_MAX_MS));
        }
        Ok(due)
    }

    fn probe_due(&mut self, scripted: bool) -> bool {
        let Some(due) = &mut self.probe_after_ms else {
            return scripted;
        };
        if self.now_ms < *due {
            return false;
        }
        *due = self.now_ms.saturating_add(STREAM_RTO_MS);
        true
    }

    /// What to send when the peer is owed no answer.
    fn next_segment(
        &mut self,
        call: StreamCall<'_>,
        sent: &mut usize,
        idle: u32,
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpSegment>, NetError> {
        match call {
            StreamCall::Send(data) if *sent < data.len() => {
                let room = if self.may_send(call, *sent) {
                    let rwnd_room = self.send_edge.wrapping_sub(self.ep.snd_nxt) as usize;
                    rwnd_room.min(self.cwnd_room())
                } else if !self.unacknowledged()
                    && self.cwnd_room() > 0
                    && self.probe_due(self.quiet >= STREAM_PROBE_STEPS)
                {
                    1
                } else {
                    return self.again(budget);
                };
                let rest = &data[*sent..];
                let next = &rest[..rest.len().min(room).min(128)];
                let segment = self.ep.send_data(next, self.now_ms, budget)?;
                *sent += next.len();
                Ok(Some(segment))
            }
            StreamCall::Receive => {
                if let Some(seg) = self.again(budget)? {
                    Ok(Some(seg))
                } else if idle > 0
                    && idle.is_multiple_of(STREAM_PROBE_STEPS)
                    && self.room() > 0
                    && !self.at_end()
                {
                    // Re-announce our open receive window if the opening ACK after a prior
                    // zero-window drain was lost on a lossy link.
                    Ok(Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?))
                } else {
                    Ok(None)
                }
            }
            StreamCall::Room => {
                let again = self.again(budget)?;
                let asks = self.quiet > 0 && self.quiet.is_multiple_of(STREAM_PROBE_STEPS);
                if again.is_some() || self.unacknowledged() || !self.probe_due(asks) {
                    return Ok(again);
                }
                // The peer may have said that it has room, and that was lost. It answers a
                // segment from before what it expects with where it stands (RFC 9293 §3.8.4).
                let before = self.ep.snd_nxt.wrapping_sub(1);
                Ok(Some(self.ep.make_seg(before, TCP_ACK, &[])?))
            }
            StreamCall::Finish | StreamCall::Close if !self.finished => {
                let segment = self.ep.close(self.now_ms, budget)?;
                self.finished = true;
                Ok(Some(segment))
            }
            _ => self.again(budget),
        }
    }

    /// Write `segment` as a frame into `out`, with the acknowledgement that is
    /// due now and `window` as the room for more.
    fn encode(
        &mut self,
        mut segment: TcpSegment,
        window: usize,
        out: &mut [u8],
    ) -> Result<usize, NetError> {
        if (segment.hdr.flags & TCP_ACK) != 0 {
            segment.hdr.ack = self.ep.rcv_nxt;
        }
        segment.hdr.window = window.min(STREAM_WINDOW) as u16;
        self.ip_ident = self.ip_ident.wrapping_add(1);
        encode_tcp_eth_frame(
            self.link.local_mac,
            self.link.gateway_mac,
            self.link.local_ip,
            self.link.remote_ip,
            self.ip_ident,
            segment.hdr,
            segment.payload_slice(),
            out,
        )
    }

    /// Take in one received frame, and return the answer it is owed. A frame
    /// that is not this connection's, or is damaged, changes nothing.
    fn on_frame(
        &mut self,
        input: StreamInput,
        rx: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpSegment>, StreamError> {
        let (ip, mut tcp, mut payload) = match &input {
            StreamInput::Checked(p) => (p.ip, p.header, p.payload.as_slice()),
            StreamInput::Raw(n) => {
                let Ok((_, ip, tcp, bytes)) = decode_tcp_eth_frame(&rx[..*n]) else {
                    return Ok(None);
                };
                (ip, tcp, bytes)
            }
        };
        if (ip.src, tcp.src_port) != (self.link.remote_ip, self.link.remote_port)
            || (ip.dst, tcp.dst_port) != (self.link.local_ip, self.link.local_port)
        {
            return Ok(None);
        }
        let opening = self.ep.state == TcpState::SynSent;
        let edge = self.ep.rcv_nxt.wrapping_add(self.room() as u32);
        if (tcp.flags & TCP_RST) != 0 {
            // RFC 5961 §3.2: only an exact-sequence RST aborts an established
            // connection; a strictly in-window RST elicits a challenge ACK.
            if opening {
                if (tcp.flags & TCP_ACK) != 0 && tcp.ack == self.ep.snd_nxt {
                    self.reset = true;
                    return Err(StreamError::Refused);
                }
                return Ok(None);
            }
            if tcp.seq == self.ep.rcv_nxt {
                self.reset = true;
                return Err(StreamError::Reset);
            }
            if seq_lt(self.ep.rcv_nxt, tcp.seq) && seq_lt(tcp.seq, edge) {
                return Ok(Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?));
            }
            return Ok(None);
        }
        // Until the handshake goes on, whatever the peer sends makes it older.
        self.quiet = if self.opening() {
            self.quiet.saturating_add(1)
        } else {
            0
        };
        // A SYN and a FIN take a number each, like a byte.
        let marks = [TCP_SYN, TCP_FIN].map(|flag| u32::from((tcp.flags & flag) != 0));
        let last = tcp
            .seq
            .wrapping_add(payload.len() as u32 + marks[0] + marks[1]);
        // An ACK without a number of its own has the one that comes after all that the peer has sent. That is the edge
        // if the peer has filled the window, one more if it then probed with a byte, and two if a FIN followed.
        let bare = last == tcp.seq;
        let limit = edge.wrapping_add(if bare { 3 } else { 0 });
        let fits = if seq_lt(tcp.seq, self.ep.rcv_nxt) {
            seq_lt(self.ep.rcv_nxt, last)
        } else {
            tcp.seq == self.ep.rcv_nxt || seq_lt(tcp.seq, limit)
        };
        if !opening && !fits {
            // Nothing in it lies in the receive window, so its acknowledgement does not count either. The peer hears
            // where the connection stands (RFC 9293 §3.10.7.4). The number that is due next fits also without any
            // room: a peer that probes a closed window still acknowledges.
            return Ok(Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?));
        }
        if (tcp.flags & TCP_ACK) != 0
            && seq_le(self.ep.snd_una, tcp.ack)
            && seq_le(tcp.ack, self.ep.snd_nxt)
        {
            if !self.opening() && self.silent_since_ms.is_some() {
                self.silent_since_ms = Some(self.now_ms);
            }
            if tcp.ack != self.ep.snd_una {
                self.ep.rto_ms = STREAM_RTO_MS;
            }
            self.send_edge = tcp.ack.wrapping_add(u32::from(tcp.window));
        }
        if opening {
            return Ok(self.ep.on_segment(
                &TcpSegment {
                    hdr: tcp,
                    len: 0,
                    payload: [0; 128],
                },
                self.now_ms,
                budget,
            )?);
        }
        // A repeated handshake, a probe of the window, or bytes: all are owed
        // the acknowledgement that stands. A bare one from ahead is not, or two
        // sides that both miss bytes would go on answering each other.
        let owed = !bare
            && (tcp.seq != self.ep.rcv_nxt || !payload.is_empty() || (tcp.flags & TCP_SYN) != 0);
        let end = tcp.seq.wrapping_add(payload.len() as u32);
        if self.deaf && self.finished && !payload.is_empty() && seq_lt(self.ep.rcv_nxt, end) {
            self.refusal = Some(self.ep.make_seg(tcp.ack, TCP_RST | TCP_ACK, &[])?);
            self.reset = true;
            return Err(StreamError::Reset);
        }
        if seq_lt(edge, end) {
            // More than there was room for.
            let over = edge.wrapping_sub(tcp.seq) as i32;
            payload = &payload[..payload.len().min(over.max(0) as usize)];
            tcp.flags &= !TCP_FIN;
        }
        let answer = if self.ep.state == TcpState::Closed {
            // Both ends are finished, and one may not know it yet.
            if (tcp.flags & TCP_ACK) != 0 {
                let _ = self.ep.process_ack(tcp, payload.len(), self.now_ms);
            }
            None
        } else {
            ingest_large_tcp_payload(&mut self.ep, tcp, payload, self.now_ms, budget)?
        };
        Ok(match answer {
            None if owed => Some(self.ep.make_seg(self.ep.snd_nxt, TCP_ACK, &[])?),
            answer => answer,
        })
    }
}

/// Look for a peer that asks for a connection to `port` of the machine with
/// the addresses `own`, until `patience` frames or quiet steps have passed. The
/// peer has no answer yet, so a caller may still leave it without one: the
/// first call on the stream, [`StreamCall::Connect`], sends it.
///
/// `transport` is that of [`TcpStream::run`], and `seed` makes the first
/// sequence number, which must not be one that others can guess.
pub fn tcp_listen<F>(
    own: ([u8; 6], [u8; 4]),
    port: u16,
    seed: u64,
    patience: u32,
    mut transport: F,
    budget: &mut AllocBudget,
) -> Result<Option<TcpStream>, NetError>
where
    F: FnMut(Option<&[u8]>, &mut [u8], bool) -> Result<Option<usize>, NetError>,
{
    let mut tx = frame_buffer(budget)?;
    let mut rx = frame_buffer(budget)?;
    let mut raw = 0usize;
    for _ in 0..patience {
        let answer = (raw > 0).then(|| &tx[..raw]);
        let got = transport(answer, &mut rx, true)?;
        raw = 0;
        let Some(frame) = got.and_then(|n| rx.get(..n)) else {
            continue;
        };
        if let Some(stream) = TcpStream::asked_for(frame, own, port, seed, budget)? {
            return Ok(Some(stream));
        }
        raw = maybe_reply_arp_frame(own.0, own.1, frame, &mut tx)?.unwrap_or(0);
    }
    if raw > 0 {
        // Whoever asks for the machine's address is about to ask for more.
        let got = transport(Some(&tx[..raw]), &mut rx, false)?;
        if let Some(frame) = got.and_then(|n| rx.get(..n)) {
            return TcpStream::asked_for(frame, own, port, seed, budget);
        }
    }
    Ok(None)
}

/// One frame's worth of zeroed memory.
fn frame_buffer(budget: &mut AllocBudget) -> Result<alloc::vec::Vec<u8>, NetError> {
    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut frame = alloc::vec::Vec::new();
    frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    frame.resize(MAX_ETH_FRAME_BYTES, 0);
    Ok(frame)
}

/// Parsed HTTP/1.0 response retrieved over raw L2 Ethernet+IPv4+TCP frames.
pub struct HttpL2Response {
    pub status_code: u16,
    pub raw: FallibleVec<u8>,
    pub body_offset: usize,
    pub frames_sent: u32,
    pub frames_received: u32,
}

impl HttpL2Response {
    pub fn body(&self) -> &[u8] {
        &self.raw.as_slice()[self.body_offset..]
    }
}

/// Execute a wire-format `HTTP/1.0 GET` over raw L2 Ethernet+IPv4+TCP frames (`NET.01` + `DRV.04`).
pub fn http_get_l2<F>(
    cfg: L2LinkConfig,
    host: &str,
    path: &str,
    max_steps: usize,
    transport: F,
    budget: &mut AllocBudget,
) -> Result<HttpL2Response, NetError>
where
    F: FnMut(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError>,
{
    if path.is_empty()
        || !path.starts_with('/')
        || host.is_empty()
        || host.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return Err(NetError::InvalidIpHeader);
    }
    let req_cap = 4 + path.len() + 11 + 6 + host.len() + 23;
    let mut req =
        FallibleVec::try_with_capacity(req_cap, budget).map_err(|_| NetError::OutOfMemory)?;
    for part in [
        b"GET ".as_slice(),
        path.as_bytes(),
        b" HTTP/1.0\r\nHost: ".as_slice(),
        host.as_bytes(),
        b"\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        req.try_extend_from_slice(part, budget)
            .map_err(|_| NetError::OutOfMemory)?;
    }

    let report = tcp_l2_request_response(cfg, req.as_slice(), 0, max_steps, transport, budget)?;
    let raw_slice = report.response.as_slice();
    // Parse "HTTP/1.x NNN ..." status line and "\r\n\r\n" header terminator strictly!
    if raw_slice.len() < 12
        || !raw_slice.starts_with(b"HTTP/1.")
        || !matches!(raw_slice[7], b'0' | b'1')
        || raw_slice[8] != b' '
        || (raw_slice.len() > 12 && raw_slice[12] != b' ' && !raw_slice[12..].starts_with(b"\r\n"))
    {
        return Err(NetError::TruncatedPacket);
    }
    let d0 = raw_slice[9].wrapping_sub(b'0');
    let d1 = raw_slice[10].wrapping_sub(b'0');
    let d2 = raw_slice[11].wrapping_sub(b'0');
    if d0 > 9 || d1 > 9 || d2 > 9 {
        return Err(NetError::InvalidIpHeader);
    }
    let status_code = u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2);
    let body_offset = raw_slice
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .ok_or(NetError::TruncatedPacket)?;

    Ok(HttpL2Response {
        status_code,
        raw: report.response,
        body_offset,
        frames_sent: report.frames_sent,
        frames_received: report.frames_received,
    })
}

/// If `rx` is an Ethernet ARP Who-Has request for `local_ip`, write a valid
/// ARP reply into `out` and return its length.
pub fn maybe_reply_arp_frame(
    local_mac: [u8; 6],
    local_ip: [u8; 4],
    rx: &[u8],
    out: &mut [u8],
) -> Result<Option<usize>, NetError> {
    let Ok((eth, payload)) = decode_eth(rx) else {
        return Ok(None);
    };
    if eth.ethertype != ETHERTYPE_ARP {
        return Ok(None);
    }
    let Ok(req) = decode_arp(payload) else {
        return Ok(None);
    };
    if req.oper != 1 || req.tpa != local_ip {
        return Ok(None);
    }
    let mut arp_buf = [0u8; ARP_LEN];
    let arp_len = encode_arp(
        ArpPacket {
            oper: 2,
            sha: local_mac,
            spa: local_ip,
            tha: req.sha,
            tpa: req.spa,
        },
        &mut arp_buf,
    )?;
    let frame_len = encode_eth(
        EthHeader {
            dst: req.sha,
            src: local_mac,
            ethertype: ETHERTYPE_ARP,
        },
        &arp_buf[..arp_len],
        out,
    )?;
    Ok(Some(frame_len))
}

/// Encode an Ethernet+IPv4+UDP datagram into `out` with real IPv4 and UDP checksums.
#[allow(clippy::too_many_arguments)]
pub fn encode_udp_eth_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ident: u16,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<usize, NetError> {
    let udp_cap = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::OversizedLength)?;
    let ip_cap = IPV4_MIN_HEADER_LEN
        .checked_add(udp_cap)
        .ok_or(NetError::OversizedLength)?;
    let eth_cap = ETH_HEADER_LEN
        .checked_add(ip_cap)
        .ok_or(NetError::OversizedLength)?;
    if eth_cap > MAX_ETH_FRAME_BYTES || out.len() < eth_cap {
        return Err(NetError::BufferFull);
    }
    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut udp_buf = alloc::vec::Vec::new();
    udp_buf
        .try_reserve_exact(udp_cap)
        .map_err(|_| NetError::OutOfMemory)?;
    udp_buf.resize(udp_cap, 0);
    let udp_len = encode_udp_ipv4(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload,
        udp_buf.as_mut_slice(),
    )?;

    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut ip_buf = alloc::vec::Vec::new();
    ip_buf
        .try_reserve_exact(ip_cap)
        .map_err(|_| NetError::OutOfMemory)?;
    ip_buf.resize(ip_cap, 0);
    let ip_len = encode_ipv4(
        src_ip,
        dst_ip,
        PROTO_UDP,
        ident,
        0,
        false,
        &udp_buf.as_slice()[..udp_len],
        ip_buf.as_mut_slice(),
    )?;
    encode_eth(
        EthHeader {
            dst: dst_mac,
            src: src_mac,
            ethertype: ETHERTYPE_IPV4,
        },
        &ip_buf.as_slice()[..ip_len],
        out,
    )
}

/// Decode an Ethernet+IPv4+UDP datagram, validating Ethernet, IPv4, and UDP checksums.
pub fn decode_udp_eth_frame(
    frame: &[u8],
) -> Result<(EthHeader, Ipv4Header, u16, u16, &[u8]), NetError> {
    let (eth, ip_bytes) = decode_eth(frame)?;
    if eth.ethertype != ETHERTYPE_IPV4 {
        return Err(NetError::InvalidIpHeader);
    }
    let (ip, udp_bytes) = decode_ipv4(ip_bytes)?;
    if ip.protocol != PROTO_UDP || ip.more_fragments || ip.frag_offset_bytes != 0 {
        return Err(NetError::InvalidIpHeader);
    }
    let (src_port, dst_port, payload) = decode_udp_ipv4(ip.src, ip.dst, udp_bytes)?;
    Ok((eth, ip, src_port, dst_port, payload))
}

/// The most sockets that a [`DatagramTable`] has.
pub const DATAGRAM_SOCKETS: usize = 8;
/// The most datagrams that wait in one of them.
pub const DATAGRAMS_WAITING: usize = 8;
/// The most bytes that wait in all of them. Whoever can reach the machine
/// decides how much arrives, and the kernel's heap is small.
pub const DATAGRAM_BYTES_WAITING: usize = 32 * 1024;

/// The most bytes that a datagram can carry in one frame of Ethernet, whose
/// packet has 1500 with the heads of IPv4 and UDP.
pub const DATAGRAM_ON_WIRE: usize = 1500 - IPV4_MIN_HEADER_LEN - 8;

/// An address and a port there.
pub type Place = ([u8; 4], u16);

/// Every address of the machine, as the address of a socket.
pub const EVERY_ADDRESS: [u8; 4] = [0; 4];

/// Whether `ip` stays inside each machine (RFC 1122, 3.2.1.3).
#[must_use]
pub const fn is_loopback(ip: [u8; 4]) -> bool {
    ip[0] == 127
}

/// Whether one machine on a network can have the address `ip`.
const fn is_host(ip: [u8; 4]) -> bool {
    ip[0] != 0 && ip[0] != 127 && ip[0] < 224
}

/// A place for one open file on a shared receive queue. Reusing the port
/// does not bring back a previous file's place or its unread bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpInbox(u64);

/// Four full-size frames at most per socket, including on a listener.
pub const TCP_SEGMENTS_WAITING: usize = 4;

struct ReceivedTcp {
    source: [u8; 6],
    ip: Ipv4Header,
    header: TcpHeader,
    payload: alloc::vec::Vec<u8>,
}

struct Receiver {
    id: TcpInbox,
    local: Place,
    peer: Option<Place>,
    waiting: alloc::collections::VecDeque<ReceivedTcp>,
}

/// The connections and listeners sharing one card (`fos-rhdgw`).
/// A receiver belongs to its socket even while some other process runs.
#[derive(Default)]
pub struct TcpTable {
    receivers: alloc::vec::Vec<Receiver>,
    last: u64,
}

impl TcpTable {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receivers.is_empty()
    }

    /// There is work for this socket, possibly just a duplicate or an ACK.
    /// Only the stream processing it can decide what becomes readable.
    #[must_use]
    pub fn is_waiting(&self, id: TcpInbox) -> bool {
        self.receivers
            .iter()
            .any(|r| r.id == id && !r.waiting.is_empty())
    }

    /// Automatic source-port assignment must leave the card's existing
    /// connections and listeners alone, including for a one-shot exchange.
    #[must_use]
    pub fn is_taken(&self, port: u16) -> bool {
        self.receivers.iter().any(|r| r.local.1 == port)
    }

    fn bind(
        &mut self,
        local: Place,
        peer: Option<Place>,
        budget: &mut AllocBudget,
    ) -> Result<TcpInbox, NetError> {
        if local.1 == 0
            || !is_host(local.0)
            || self
                .receivers
                .iter()
                .any(|r| r.local == local && r.peer == peer)
        {
            return Err(NetError::InvalidTcpState);
        }
        let id = TcpInbox(self.last.checked_add(1).ok_or(NetError::PoolExhausted)?);
        budget.charge().map_err(|_| NetError::OutOfMemory)?;
        self.receivers
            .try_reserve(1)
            .map_err(|_| NetError::OutOfMemory)?;
        self.receivers.push(Receiver {
            id,
            local,
            peer,
            waiting: alloc::collections::VecDeque::new(),
        });
        self.last = id.0;
        Ok(id)
    }

    /// Listen on the card's own address. Loopback never goes to the card.
    pub fn listen(&mut self, local: Place, budget: &mut AllocBudget) -> Result<TcpInbox, NetError> {
        self.bind(local, None, budget)
    }

    /// Give back a place and everything in it. A stale close cannot affect
    /// a new connection to the same peer.
    pub fn close(&mut self, id: TcpInbox) {
        if let Some(i) = self.receivers.iter().position(|r| r.id == id) {
            self.receivers.swap_remove(i);
        }
    }

    fn receiver(&mut self, id: TcpInbox) -> Result<&mut Receiver, NetError> {
        self.receivers
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(NetError::NoMatchingFlow)
    }

    fn deliver(
        &mut self,
        eth: EthHeader,
        ip: Ipv4Header,
        body: &[u8],
        exchange: Option<&L2LinkConfig>,
        budget: &mut AllocBudget,
    ) -> Routed {
        if !is_host(ip.src)
            || !is_host(ip.dst)
            || ip.src == ip.dst
            || eth.src[0] & 1 != 0
            || eth.src == [0; 6]
            || eth.src == eth.dst
        {
            return Routed::Taken;
        }
        let Ok((header, payload)) = decode_tcp_ipv4(ip.src, ip.dst, body) else {
            return Routed::Taken;
        };
        let local = (ip.dst, header.dst_port);
        let peer = (ip.src, header.src_port);
        // A connection, including a single exchange, wins over a listener.
        let exact = self
            .receivers
            .iter()
            .position(|r| r.local == local && r.peer == Some(peer));
        if exact.is_none()
            && exchange.is_some_and(|cfg| {
                (cfg.local_ip, cfg.local_port) == local && (cfg.remote_ip, cfg.remote_port) == peer
            })
        {
            return Routed::Elsewhere;
        }
        let index = exact.or_else(|| {
            self.receivers
                .iter()
                .position(|r| r.local == local && r.peer.is_none())
        });
        if let Some(i) = index {
            let r = &mut self.receivers[i];
            if r.peer.is_none() {
                // LISTEN (RFC 9293 §3.10.7.2). A SYN is only a request:
                // no SYN-ACK until the caller accepts it under its permit.
                if header.flags & TCP_RST != 0 {
                    return Routed::Taken;
                }
                if header.flags & TCP_ACK != 0 {
                    return reset_for(eth, ip, header, payload.len());
                }
                if header.flags & (TCP_SYN | TCP_FIN) != TCP_SYN
                    || r.waiting
                        .iter()
                        .any(|p| (p.ip.src, p.header.src_port) == peer)
                {
                    return Routed::Taken;
                }
            }
            if r.waiting.len() >= TCP_SEGMENTS_WAITING
                || budget.charge().is_err()
                || r.waiting.try_reserve(1).is_err()
            {
                return Routed::Taken;
            }
            let mut bytes = alloc::vec::Vec::new();
            if !payload.is_empty()
                && (budget.charge().is_err() || bytes.try_reserve_exact(payload.len()).is_err())
            {
                return Routed::Taken;
            }
            bytes.extend_from_slice(payload);
            r.waiting.push_back(ReceivedTcp {
                source: eth.src,
                ip,
                header,
                payload: bytes,
            });
            return Routed::Taken;
        }
        reset_for(eth, ip, header, payload.len())
    }
}

/// What remains for the card owner after sorting a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Routed {
    /// An ARP request, or something for a separate exchange.
    Elsewhere,
    /// A socket has it, or it was dropped.
    Taken,
    /// A reply, if this turn has permission to speak.
    Reset([u8; ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + TCP_HEADER_LEN]),
}

/// CLOSED (RFC 9293 §3.10.7.1). SYN and FIN each occupy one sequence number.
fn reset_for(eth: EthHeader, ip: Ipv4Header, h: TcpHeader, bytes: usize) -> Routed {
    if h.flags & TCP_RST != 0 {
        return Routed::Taken;
    }
    let (flags, seq, ack) = if h.flags & TCP_ACK != 0 {
        (TCP_RST, h.ack, 0)
    } else {
        let count = bytes as u32 + (h.flags & (TCP_SYN | TCP_FIN)).count_ones();
        (TCP_RST | TCP_ACK, 0, h.seq.wrapping_add(count))
    };
    let reply = TcpHeader {
        src_port: h.dst_port,
        dst_port: h.src_port,
        seq,
        ack,
        flags,
        window: 0,
    };
    let mut out = [0; ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + TCP_HEADER_LEN];
    match encode_tcp_eth_frame(eth.dst, eth.src, ip.dst, ip.src, 0, reply, &[], &mut out) {
        Ok(n) if n == out.len() => Routed::Reset(out),
        _ => Routed::Taken,
    }
}

/// The owner of the shared card lends these queues to each call.
pub struct SocketRx<'a> {
    pub own: ([u8; 6], [u8; 4]),
    pub tcp: &'a mut TcpTable,
    pub datagrams: &'a mut DatagramTable,
}

/// How much a transport step should receive after sending its frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receive {
    /// No receive descriptor may be taken, even if ready.
    None,
    /// Look for a ready descriptor without waiting for another to arrive.
    Look,
    /// A bounded wait for the network is permitted.
    Wait,
}

/// The length of a received frame, or `None` if the step received nothing.
pub type CardResult = Result<Option<usize>, NetError>;

/// A single exchange with the card below the shared socket queues.
/// The optional send precedes the receive, even on a send-only step.
pub type CardStep<'a> = dyn FnMut(Option<&[u8]>, &mut [u8], Receive) -> CardResult + 'a;

enum StreamInput {
    Raw(usize),
    Checked(ReceivedTcp),
}

impl SocketRx<'_> {
    /// One place for both the simulated wire and the driver to sort ingress.
    /// A one-shot TCP exchange reserves only its own endpoints.
    pub fn deliver(
        &mut self,
        frame: &[u8],
        exchange: Option<&L2LinkConfig>,
        budget: &mut AllocBudget,
    ) -> Routed {
        let Some((eth, ip, body)) = local_ipv4(self.own, frame) else {
            return Routed::Elsewhere;
        };
        if ip.protocol == PROTO_TCP {
            if frame.len() > MAX_ETH_FRAME_BYTES {
                return Routed::Taken;
            }
            return self.tcp.deliver(eth, ip, body, exchange, budget);
        }
        match self.datagrams.deliver_ip(ip, body, budget) {
            Delivered::Elsewhere => Routed::Elsewhere,
            Delivered::Dropped | Delivered::Waits(_) => Routed::Taken,
        }
    }

    /// One listener turn. A caller queued by an unrelated exchange comes
    /// first, without a second decode or any reply on the wire.
    pub fn listen_once<F>(
        &mut self,
        id: TcpInbox,
        seed: u64,
        turn: StreamTurn,
        transport: F,
        budget: &mut AllocBudget,
    ) -> Result<Option<TcpStream>, NetError>
    where
        F: FnMut(Option<&[u8]>, &mut [u8], Receive) -> CardResult,
    {
        let receiver = self.tcp.receiver(id)?;
        if receiver.peer.is_some() || receiver.local.0 != self.own.1 {
            return Err(NetError::NoMatchingFlow);
        }
        let mut rx = frame_buffer(budget)?;
        let mut transport = turn.limit(transport);
        let mut answer = [0; 64];
        let mut tx = None;
        for how in [Receive::Wait, Receive::Look] {
            match self.step(id, tx, &mut rx, how, &mut transport, budget)? {
                Some(StreamInput::Checked(p)) => {
                    return TcpStream::from_request(
                        self.own, p.source, p.ip.src, p.header, seed, budget,
                    )
                    .map(Some);
                }
                Some(StreamInput::Raw(n)) if how == Receive::Wait => {
                    let Some(len) =
                        maybe_reply_arp_frame(self.own.0, self.own.1, &rx[..n], &mut answer)?
                    else {
                        break;
                    };
                    tx = Some(&answer[..len]);
                }
                _ => break,
            }
        }
        Ok(None)
    }

    /// Deliver older segments before polling again. A queued answer never
    /// suppresses a pending send. Bound work even under unrelated traffic.
    fn step<F>(
        &mut self,
        id: TcpInbox,
        mut tx: Option<&[u8]>,
        rx: &mut [u8],
        how: Receive,
        transport: &mut F,
        budget: &mut AllocBudget,
    ) -> Result<Option<StreamInput>, NetError>
    where
        F: FnMut(Option<&[u8]>, &mut [u8], Receive, usize) -> CardResult,
    {
        // No caller to process the next packet on a reset or a final
        // retransmission. Leave both the inbox and the card intact.
        if how == Receive::None {
            transport(tx, rx, how, 0)?;
            return Ok(None);
        }
        for index in 0..DATAGRAMS_WAITING {
            let queue = &mut self.tcp.receiver(id)?.waiting;
            if !queue.is_empty() {
                if tx.is_some() {
                    transport(tx, rx, Receive::None, index)?;
                }
                return Ok(queue.pop_front().map(StreamInput::Checked));
            }
            let Some(n) = transport(tx.take(), rx, how, index)? else {
                return Ok(None);
            };
            let frame = rx.get(..n).ok_or(NetError::OversizedLength)?;
            match self.deliver(frame, None, budget) {
                // Never give rejected Ethernet/IP traffic to the standalone
                // TCP decoder. Only ARP is handled by the caller here.
                Routed::Elsewhere if frame.get(12..14) == Some(&ETHERTYPE_ARP.to_be_bytes()) => {
                    return Ok(Some(StreamInput::Raw(n)));
                }
                Routed::Elsewhere | Routed::Taken => {}
                Routed::Reset(reply) => {
                    transport(Some(&reply), rx, Receive::None, index)?;
                }
            }
        }
        Ok(self
            .tcp
            .receiver(id)?
            .waiting
            .pop_front()
            .map(StreamInput::Checked))
    }
}

fn local_ipv4(own: ([u8; 6], [u8; 4]), frame: &[u8]) -> Option<(EthHeader, Ipv4Header, &[u8])> {
    let (eth, packet) = decode_eth(frame).ok()?;
    if eth.ethertype != ETHERTYPE_IPV4 || eth.dst != own.0 {
        return None;
    }
    let (ip, body) = decode_ipv4(packet).ok()?;
    if ip.dst != own.1 || ip.more_fragments || ip.frag_offset_bytes != 0 {
        return None;
    }
    Some((eth, ip, body))
}

/// A received datagram and who sent it.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram {
    pub ip: [u8; 4],
    pub port: u16,
    pub payload: alloc::vec::Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramError {
    /// The table has no socket with this number.
    NoSocket,
    /// The table is full.
    TooMany,
    /// The socket has a port already.
    Bound,
    /// Another socket has the port there, or no port was free to choose.
    PortTaken,
}

/// What became of a frame that [`DatagramTable::deliver`] has looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivered {
    /// The socket with this number has something new.
    Waits(u64),
    /// It was for a socket here, which does not get it.
    Dropped,
    /// It is for nobody in the table.
    Elsewhere,
}

struct DatagramSocket {
    number: u64,
    /// The address that it receives on, or [`EVERY_ADDRESS`].
    ip: [u8; 4],
    /// Whether the address stays when the peer is taken away.
    named: bool,
    /// Zero until it has one.
    port: u16,
    /// Whether the table chose the port.
    chosen: bool,
    peer: Option<Place>,
    waiting: alloc::collections::VecDeque<Datagram>,
    /// Datagrams kept and refusals reported to this socket, modulo 2^64.
    arrivals: u64,
    /// The peer's machine said that nobody listens on the peer's port.
    refused: bool,
    ended: Ended,
}

impl DatagramSocket {
    fn note_refusal(&mut self) {
        self.refused = true;
        self.arrivals = self.arrivals.wrapping_add(1);
    }

    /// Whether what comes to `place` is for this socket, or for its port at
    /// least.
    fn is_at(&self, place: Place) -> bool {
        self.port != 0 && self.port == place.1 && (self.ip == place.0 || self.ip == EVERY_ADDRESS)
    }

    /// Whether another machine can send it anything.
    const fn hears(&self) -> bool {
        self.port != 0 && !is_loopback(self.ip)
    }
}

/// The sides of a socket that its program has shut down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    pub receive: bool,
    pub send: bool,
}

/// The datagram sockets of one machine and what waits in them (`fos-no9pa`).
/// It sends nothing. The owner of the network card gives every frame that
/// arrives to [`Self::deliver`], whatever the card was asked for, so that an
/// answer that comes between two calls waits for the next one.
pub struct DatagramTable {
    sockets: [Option<DatagramSocket>; DATAGRAM_SOCKETS],
    /// The number of the last socket that was opened. None is used twice.
    last: u64,
}

impl Default for DatagramTable {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sockets: [const { None }; DATAGRAM_SOCKETS],
            last: 0,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sockets.iter().all(Option::is_none)
    }

    /// Whether another machine can send something to one of the sockets, so that
    /// the network card has to receive.
    #[must_use]
    pub fn listens(&self) -> bool {
        self.sockets.iter().flatten().any(DatagramSocket::hears)
    }

    /// Whether this socket is one of those.
    pub fn hears(&self, number: u64) -> Result<bool, DatagramError> {
        self.socket(number).map(DatagramSocket::hears)
    }

    /// The bytes that wait in all sockets.
    #[must_use]
    pub fn bytes_waiting(&self) -> usize {
        let waiting = self.sockets.iter().flatten().flat_map(|s| &s.waiting);
        waiting.map(|datagram| datagram.payload.len()).sum()
    }

    fn socket(&self, number: u64) -> Result<&DatagramSocket, DatagramError> {
        let mut sockets = self.sockets.iter().flatten();
        sockets
            .find(|s| s.number == number)
            .ok_or(DatagramError::NoSocket)
    }

    fn socket_mut(&mut self, number: u64) -> Result<&mut DatagramSocket, DatagramError> {
        let mut sockets = self.sockets.iter_mut().flatten();
        sockets
            .find(|s| s.number == number)
            .ok_or(DatagramError::NoSocket)
    }

    /// A socket without a port and without a peer.
    pub fn open(&mut self) -> Result<u64, DatagramError> {
        let place = self.sockets.iter_mut().find(|place| place.is_none());
        let place = place.ok_or(DatagramError::TooMany)?;
        self.last += 1;
        *place = Some(DatagramSocket {
            number: self.last,
            ip: EVERY_ADDRESS,
            named: false,
            port: 0,
            chosen: false,
            peer: None,
            waiting: alloc::collections::VecDeque::new(),
            arrivals: 0,
            refused: false,
            ended: Ended::default(),
        });
        Ok(self.last)
    }

    /// The socket is gone, with its port and everything that waited in it.
    pub fn close(&mut self, number: u64) -> Result<(), DatagramError> {
        self.socket(number)?;
        for place in &mut self.sockets {
            if place.as_ref().is_some_and(|s| s.number == number) {
                *place = None;
            }
        }
        Ok(())
    }

    /// Give the socket the port of `at`, on the address there or on every one.
    /// If the port is zero, it gets the first free one of those that `choose`
    /// names.
    pub fn bind(
        &mut self,
        number: u64,
        at: Place,
        choose: impl FnMut() -> u16,
    ) -> Result<(), DatagramError> {
        if self.socket(number)?.port != 0 {
            return Err(DatagramError::Bound);
        }
        let taken = |s: &DatagramSocket| {
            s.port == at.1 && (s.ip == at.0 || s.ip == EVERY_ADDRESS || at.0 == EVERY_ADDRESS)
        };
        let port = match at.1 {
            0 => self.free_port(choose),
            _ if self.sockets.iter().flatten().any(taken) => Err(DatagramError::PortTaken),
            port => Ok(port),
        };
        // One that had an address and finds the port taken has none after that.
        let ip = if port.is_ok() { at.0 } else { EVERY_ADDRESS };
        let socket = self.socket_mut(number)?;
        (socket.ip, socket.named) = (ip, ip != EVERY_ADDRESS);
        (socket.port, socket.chosen) = (port?, at.1 == 0);
        Ok(())
    }

    /// The first port of those that `choose` names which no socket has on any
    /// address.
    fn free_port(&self, mut choose: impl FnMut() -> u16) -> Result<u16, DatagramError> {
        // Each socket here can have one of them.
        (0..=DATAGRAM_SOCKETS)
            .map(|_| choose())
            .find(|port| *port != 0 && !self.is_taken(*port))
            .ok_or(DatagramError::PortTaken)
    }

    /// Whether a socket has `port`, on whatever address. What comes for it is
    /// the socket's, so nobody else can use it for datagrams.
    #[must_use]
    pub fn is_taken(&self, port: u16) -> bool {
        self.sockets.iter().flatten().any(|s| s.port == port)
    }

    /// Give the socket a port, if it has none.
    pub fn have_port(
        &mut self,
        number: u64,
        choose: impl FnMut() -> u16,
    ) -> Result<(), DatagramError> {
        if self.socket(number)?.port == 0 {
            let port = self.free_port(choose)?;
            let socket = self.socket_mut(number)?;
            (socket.port, socket.chosen) = (port, true);
        }
        Ok(())
    }

    /// From now on the socket gets only what `peer` sends to it, besides what
    /// waits already. It gets a port if it has none, and `source` for its
    /// address if it has every one.
    pub fn connect(
        &mut self,
        number: u64,
        peer: Place,
        source: [u8; 4],
        choose: impl FnMut() -> u16,
    ) -> Result<(), DatagramError> {
        self.have_port(number, choose)?;
        let socket = self.socket_mut(number)?;
        socket.peer = Some(peer);
        if socket.ip == EVERY_ADDRESS {
            socket.ip = source;
        }
        Ok(())
    }

    /// The socket has no peer any more, no port if the table chose it, and no
    /// address if its program did not name one.
    pub fn disconnect(&mut self, number: u64) -> Result<(), DatagramError> {
        let socket = self.socket_mut(number)?;
        socket.peer = None;
        if !socket.named {
            socket.ip = EVERY_ADDRESS;
        }
        if core::mem::take(&mut socket.chosen) {
            socket.port = 0;
        }
        Ok(())
    }

    /// Where the socket receives, with port zero if it has none, and its peer.
    pub fn names(&self, number: u64) -> Result<(Place, Option<Place>), DatagramError> {
        self.socket(number).map(|s| ((s.ip, s.port), s.peer))
    }

    /// Shut down the sides that `ended` names. The table goes on as before:
    /// what this means to a program is for its calls to say.
    pub fn end(&mut self, number: u64, ended: Ended) -> Result<(), DatagramError> {
        let socket = self.socket_mut(number)?;
        socket.ended.receive |= ended.receive;
        socket.ended.send |= ended.send;
        Ok(())
    }

    pub fn ended(&self, number: u64) -> Result<Ended, DatagramError> {
        self.socket(number).map(|s| s.ended)
    }

    /// Compare across a turn to notice arrivals while already readable.
    pub fn arrivals(&self, number: u64) -> Result<u64, DatagramError> {
        self.socket(number).map(|s| s.arrivals)
    }

    /// The datagram that has waited longest.
    pub fn first(&self, number: u64) -> Result<Option<&Datagram>, DatagramError> {
        self.socket(number).map(|s| s.waiting.front())
    }

    /// Take the datagram that has waited longest.
    pub fn take(&mut self, number: u64) -> Result<Option<Datagram>, DatagramError> {
        self.socket_mut(number).map(|s| s.waiting.pop_front())
    }

    /// Let a datagram that [`Self::take`] has just given wait again, before all
    /// others.
    pub fn put_back(&mut self, number: u64, datagram: Datagram) -> Result<(), DatagramError> {
        // Its place is free, so this takes no memory.
        self.socket_mut(number)
            .map(|s| s.waiting.push_front(datagram))
    }

    /// Whether the peer's port was refused, which is told once.
    pub fn take_refusal(&mut self, number: u64) -> Result<bool, DatagramError> {
        self.socket_mut(number)
            .map(|s| core::mem::take(&mut s.refused))
    }

    /// Whether [`Self::take_refusal`] has something to tell.
    pub fn is_refused(&self, number: u64) -> Result<bool, DatagramError> {
        self.socket(number).map(|s| s.refused)
    }

    /// Look at a frame that has arrived at the machine with `local_mac` and
    /// `local_ip`, and give its datagram to the one socket that may have it.
    pub fn deliver(
        &mut self,
        local_mac: [u8; 6],
        local_ip: [u8; 4],
        frame: &[u8],
        budget: &mut AllocBudget,
    ) -> Delivered {
        let Some((_, ip, body)) = local_ipv4((local_mac, local_ip), frame) else {
            return Delivered::Elsewhere;
        };
        self.deliver_ip(ip, body, budget)
    }

    fn deliver_ip(&mut self, ip: Ipv4Header, body: &[u8], budget: &mut AllocBudget) -> Delivered {
        match ip.protocol {
            PROTO_UDP => self.deliver_datagram(ip, body, budget),
            PROTO_ICMP => self.deliver_refusal(ip.dst, body),
            _ => Delivered::Elsewhere,
        }
    }

    fn deliver_datagram(
        &mut self,
        ip: Ipv4Header,
        body: &[u8],
        budget: &mut AllocBudget,
    ) -> Delivered {
        let Ok((from, to, payload)) = decode_udp_ipv4(ip.src, ip.dst, body) else {
            return Delivered::Elsewhere;
        };
        let room = DATAGRAM_BYTES_WAITING.saturating_sub(self.bytes_waiting());
        let (from, to) = ((ip.src, from), (ip.dst, to));
        if is_host(ip.src)
            && ip.src != ip.dst
            && let Some(socket) = self.receiver(from, to)
        {
            return Self::keep(socket, from, payload, room, budget);
        }
        self.nobody(to)
    }

    /// What became of a frame for `to` that no socket gets.
    fn nobody(&self, to: Place) -> Delivered {
        if self.sockets.iter().flatten().any(|s| s.is_at(to)) {
            Delivered::Dropped
        } else {
            Delivered::Elsewhere
        }
    }

    /// The socket that gets what comes from `from` to `to`. One whose peer that
    /// is goes before one without a peer, and then one on that address before
    /// one on every address. There can be two at one place, if one of them was
    /// on every address when the other got the port.
    fn receiver(&mut self, from: Place, to: Place) -> Option<&mut DatagramSocket> {
        let sockets = self.sockets.iter_mut().flatten();
        sockets
            .filter(|s| s.is_at(to) && s.peer.is_none_or(|peer| peer == from))
            .max_by_key(|s| (s.peer.is_some(), s.ip == to.0))
    }

    /// Bring a datagram of the socket `number`, which has a port, from the
    /// address `source` to `to`, another address of the same machine.
    pub fn pass(
        &mut self,
        number: u64,
        source: [u8; 4],
        to: Place,
        payload: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<Delivered, DatagramError> {
        let sender = self.socket(number)?;
        let (from, told) = ((source, sender.port), sender.peer == Some(to));
        let room = DATAGRAM_BYTES_WAITING.saturating_sub(self.bytes_waiting());
        if let Some(socket) = self.receiver(from, to) {
            return Ok(Self::keep(socket, from, payload, room, budget));
        }
        if told {
            self.socket_mut(number)?.note_refusal();
        }
        Ok(Delivered::Elsewhere)
    }

    /// Let a datagram wait in `socket`, if it fits.
    fn keep(
        socket: &mut DatagramSocket,
        from: Place,
        payload: &[u8],
        room: usize,
        budget: &mut AllocBudget,
    ) -> Delivered {
        if socket.waiting.len() >= DATAGRAMS_WAITING || payload.len() > room {
            return Delivered::Dropped;
        }
        let mut kept = alloc::vec::Vec::new();
        if budget.charge().is_err()
            || kept.try_reserve_exact(payload.len()).is_err()
            || budget.charge().is_err()
            || socket.waiting.try_reserve(1).is_err()
        {
            return Delivered::Dropped;
        }
        kept.extend_from_slice(payload);
        socket.waiting.push_back(Datagram {
            ip: from.0,
            port: from.1,
            payload: kept,
        });
        socket.arrivals = socket.arrivals.wrapping_add(1);
        Delivered::Waits(socket.number)
    }

    fn deliver_refusal(&mut self, local_ip: [u8; 4], body: &[u8]) -> Delivered {
        /// "Destination unreachable" and its code for a port (RFC 792).
        const PORT_UNREACHABLE: (u8, u8) = (3, 3);
        let Ok(error) = decode_icmp_error(body) else {
            return Delivered::Elsewhere;
        };
        let quoted = (error.quoted_dst_ip, error.quoted_dst_port);
        if error.quoted_proto != PROTO_UDP || error.quoted_src_ip != local_ip {
            return Delivered::Elsewhere;
        }
        let from = (local_ip, error.quoted_src_port);
        if (error.icmp_type, error.code) == PORT_UNREACHABLE
            && let Some(socket) = self.receiver(quoted, from)
            && socket.peer.is_some()
        {
            socket.note_refusal();
            return Delivered::Waits(socket.number);
        }
        self.nobody(from)
    }
}

/// Result of a wire-format L2 Ethernet+IPv4+UDP datagram exchange.
pub struct UdpL2ExchangeReport {
    pub response: FallibleVec<u8>,
    pub frames_sent: u32,
    pub frames_received: u32,
}

/// Send one IPv4/UDP datagram over raw L2 frames and wait for the peer's UDP reply,
/// answering ARP probes for `cfg.local_ip` and retransmitting at bounded intervals.
pub fn udp_l2_request_response<F>(
    cfg: L2LinkConfig,
    payload: &[u8],
    max_steps: usize,
    mut transport: F,
    budget: &mut AllocBudget,
) -> Result<UdpL2ExchangeReport, NetError>
where
    F: FnMut(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError>,
{
    if payload.is_empty() || cfg.local_port == 0 || cfg.remote_port == 0 {
        return Err(NetError::InvalidIpHeader);
    }
    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut tx_frame = alloc::vec::Vec::new();
    tx_frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    tx_frame.resize(MAX_ETH_FRAME_BYTES, 0);

    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut rx_frame = alloc::vec::Vec::new();
    rx_frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    rx_frame.resize(MAX_ETH_FRAME_BYTES, 0);

    budget.charge().map_err(|_| NetError::OutOfMemory)?;
    let mut arp_frame = alloc::vec::Vec::new();
    arp_frame
        .try_reserve_exact(MAX_ETH_FRAME_BYTES)
        .map_err(|_| NetError::OutOfMemory)?;
    arp_frame.resize(MAX_ETH_FRAME_BYTES, 0);

    let mut ip_ident = 1u16;
    let mut frames_sent = 0u32;
    let mut frames_received = 0u32;
    let mut pending_arp_len: Option<usize> = None;

    for step in 0..max_steps {
        let maybe_rx = if let Some(alen) = pending_arp_len.take() {
            frames_sent += 1;
            transport(Some(&arp_frame.as_slice()[..alen]), rx_frame.as_mut_slice())?
        } else if step == 0 || step % 16 == 0 {
            let n = encode_udp_eth_frame(
                cfg.local_mac,
                cfg.gateway_mac,
                cfg.local_ip,
                cfg.remote_ip,
                ip_ident,
                cfg.local_port,
                cfg.remote_port,
                payload,
                tx_frame.as_mut_slice(),
                budget,
            )?;
            ip_ident = ip_ident.wrapping_add(1);
            frames_sent += 1;
            transport(Some(&tx_frame.as_slice()[..n]), rx_frame.as_mut_slice())?
        } else {
            transport(None, rx_frame.as_mut_slice())?
        };

        if let Some(rx_len) = maybe_rx
            && rx_len <= rx_frame.len()
        {
            let rx = &rx_frame.as_slice()[..rx_len];
            if let Ok(Some(alen)) =
                maybe_reply_arp_frame(cfg.local_mac, cfg.local_ip, rx, arp_frame.as_mut_slice())
            {
                pending_arp_len = Some(alen);
                continue;
            }
            if let Ok((_eth, ip, sport, dport, resp)) = decode_udp_eth_frame(rx)
                && ip.src == cfg.remote_ip
                && ip.dst == cfg.local_ip
                && sport == cfg.remote_port
                && dport == cfg.local_port
            {
                frames_received += 1;
                let mut out = FallibleVec::try_with_capacity(resp.len(), budget)
                    .map_err(|_| NetError::OutOfMemory)?;
                out.try_extend_from_slice(resp, budget)
                    .map_err(|_| NetError::OutOfMemory)?;
                return Ok(UdpL2ExchangeReport {
                    response: out,
                    frames_sent,
                    frames_received,
                });
            }
        }
    }

    Err(NetError::InvalidTcpState)
}

/// Decoded RFC 1035 IPv4 `A` resource record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsARecord {
    pub ip: [u8; 4],
    pub ttl: u32,
}

/// Encode a standard recursive RFC 1035 DNS `A` (`IN`) query for `host` into `out`.
pub fn encode_dns_a_query(txid: u16, host: &[u8], out: &mut [u8]) -> Result<usize, NetError> {
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(NetError::InvalidIpHeader);
    }
    let mut pos = 12usize;
    // Compute exact QNAME length and validate every label before writing.
    for label in trimmed.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetError::InvalidIpHeader);
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(NetError::InvalidIpHeader);
        }
        pos = pos
            .checked_add(1 + label.len())
            .ok_or(NetError::OversizedLength)?;
    }
    let total = pos.checked_add(5).ok_or(NetError::OversizedLength)?;
    if total > out.len() {
        return Err(NetError::BufferFull);
    }
    // 12-byte RFC 1035 header: QR=0, OPCODE=0, RD=1 (0x0100), QDCOUNT=1.
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    let mut w = 12usize;
    for label in trimmed.split(|&b| b == b'.') {
        out[w] = label.len() as u8;
        w += 1;
        out[w..w + label.len()].copy_from_slice(label);
        w += label.len();
    }
    out[w] = 0; // root terminator
    w += 1;
    out[w..w + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    out[w + 2..w + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(w + 4)
}

fn rst_acceptable(ep: &TcpEndpoint, tcp: TcpHeader) -> bool {
    if ep.state == TcpState::SynSent {
        (tcp.flags & TCP_ACK) != 0 && tcp.ack == ep.snd_nxt
    } else {
        let edge = ep.rcv_nxt.wrapping_add(u32::from(u16::MAX));
        tcp.seq == ep.rcv_nxt || (seq_lt(ep.rcv_nxt, tcp.seq) && seq_lt(tcp.seq, edge))
    }
}

/// Decode an RFC 1035 domain name (handling compression pointers safely) into `out` as
/// lowercased dot-separated ASCII without a trailing dot, returning `(next_pos, name_len)`.
fn decode_dns_name(
    packet: &[u8],
    start: usize,
    out: &mut [u8; 256],
) -> Result<(usize, usize), NetError> {
    let mut pos = start;
    let mut next_after_name: Option<usize> = None;
    let mut out_len = 0usize;
    let mut steps = 0usize;
    while pos < packet.len() && steps < 128 {
        steps += 1;
        let len = packet[pos];
        if len == 0 {
            let end_pos = next_after_name.unwrap_or(pos + 1);
            return Ok((end_pos, out_len));
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer consumes 2 bytes at current position and jumps to target offset.
            if pos + 2 > packet.len() {
                return Err(NetError::TruncatedPacket);
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, packet[pos + 1]]));
            if ptr >= packet.len() || ptr == pos {
                return Err(NetError::InvalidIpHeader);
            }
            if next_after_name.is_none() {
                next_after_name = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(NetError::InvalidIpHeader);
        }
        let llen = usize::from(len);
        let next = pos + 1 + llen;
        if next > packet.len() {
            return Err(NetError::TruncatedPacket);
        }
        if out_len > 0 {
            if out_len >= out.len() {
                return Err(NetError::OversizedLength);
            }
            out[out_len] = b'.';
            out_len += 1;
        }
        if out_len + llen > out.len() {
            return Err(NetError::OversizedLength);
        }
        for &b in &packet[pos + 1..next] {
            out[out_len] = b.to_ascii_lowercase();
            out_len += 1;
        }
        pos = next;
    }
    Err(NetError::InvalidIpHeader)
}

fn decode_dns_a_response_checked(
    packet: &[u8],
    expected_txid: u16,
    expected_host: Option<&[u8]>,
) -> Result<DnsARecord, NetError> {
    if packet.len() < 12 {
        return Err(NetError::TruncatedPacket);
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    // Require matching TXID, QR=1, OPCODE=0 (bits 14..11), TC=0 (bit 9), RCODE=0, QDCOUNT=1.
    if txid != expected_txid
        || (flags & 0x8000) == 0
        || (flags & 0x7800) != 0
        || (flags & 0x0200) != 0
        || (flags & 0x000F) != 0
        || qdcount != 1
        || ancount == 0
    {
        return Err(NetError::NoMatchingFlow);
    }
    let mut target_buf = [0u8; 256];
    let (mut pos, mut target_len) = decode_dns_name(packet, 12, &mut target_buf)?;
    if pos + 4 > packet.len() {
        return Err(NetError::TruncatedPacket);
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    if qtype != 1 || qclass != 1 {
        return Err(NetError::NoMatchingFlow);
    }
    pos += 4;
    if let Some(host) = expected_host {
        let trimmed = host.strip_suffix(b".").unwrap_or(host);
        if trimmed.len() != target_len
            || !trimmed
                .iter()
                .zip(&target_buf[..target_len])
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        {
            return Err(NetError::NoMatchingFlow);
        }
    }
    let mut owner_buf = [0u8; 256];
    let mut cname_buf = [0u8; 256];
    let mut cname_hops = 0usize;
    for _ in 0..ancount {
        let (after_name, owner_len) = decode_dns_name(packet, pos, &mut owner_buf)?;
        pos = after_name;
        if pos + 10 > packet.len() {
            return Err(NetError::TruncatedPacket);
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        pos += 10;
        if pos + rdlen > packet.len() {
            return Err(NetError::TruncatedPacket);
        }
        let owner_matches = owner_buf[..owner_len] == target_buf[..target_len];
        if owner_matches && rtype == 5 && rclass == 1 && cname_hops < 8 {
            // Follow in-chain IN CNAME alias to validate subsequent A record owner name.
            let (cname_end, cname_len) = decode_dns_name(packet, pos, &mut cname_buf)?;
            if cname_end != pos + rdlen {
                return Err(NetError::InvalidIpHeader);
            }
            target_buf[..cname_len].copy_from_slice(&cname_buf[..cname_len]);
            target_len = cname_len;
            cname_hops += 1;
        } else if owner_matches && rtype == 1 && rclass == 1 && rdlen == 4 {
            return Ok(DnsARecord {
                ip: [
                    packet[pos],
                    packet[pos + 1],
                    packet[pos + 2],
                    packet[pos + 3],
                ],
                ttl,
            });
        }
        pos += rdlen;
    }
    Err(NetError::NoMatchingFlow)
}

/// Decode the first `IN` `A` record from an RFC 1035 DNS response matching `expected_txid`.
pub fn decode_dns_a_response(packet: &[u8], expected_txid: u16) -> Result<DnsARecord, NetError> {
    decode_dns_a_response_checked(packet, expected_txid, None)
}

/// Perform a real wire-format RFC 1035 DNS `A` lookup over L2 Ethernet/IPv4/UDP.
pub fn dns_l2_resolve_a<F>(
    cfg: L2LinkConfig,
    txid: u16,
    host: &[u8],
    max_steps: usize,
    transport: F,
    budget: &mut AllocBudget,
) -> Result<DnsARecord, NetError>
where
    F: FnMut(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError>,
{
    let mut qbuf = [0u8; 300];
    let qlen = encode_dns_a_query(txid, host, &mut qbuf)?;
    let report = udp_l2_request_response(cfg, &qbuf[..qlen], max_steps, transport, budget)?;
    decode_dns_a_response_checked(report.response.as_slice(), txid, Some(host))
}

#[cfg(test)]
mod receive_tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    fn link(port: u16) -> L2LinkConfig {
        L2LinkConfig {
            local_mac: [2, 1, 2, 3, 4, 5],
            gateway_mac: [2, 6, 7, 8, 9, 10],
            local_ip: [10, 0, 2, 15],
            remote_ip: [10, 0, 2, 2],
            local_port: port,
            remote_port: 8080,
            seed: u64::from(port),
        }
    }

    fn peer(cfg: L2LinkConfig, flags: u8, seq: u32, ack: u32, data: &[u8]) -> Vec<u8> {
        peer_window(cfg, flags, seq, ack, data, 4096)
    }

    fn peer_window(
        cfg: L2LinkConfig,
        flags: u8,
        seq: u32,
        ack: u32,
        data: &[u8],
        window: u16,
    ) -> Vec<u8> {
        let mut bytes = alloc::vec![0; MAX_ETH_FRAME_BYTES];
        let n = encode_tcp_eth_frame(
            cfg.gateway_mac,
            cfg.local_mac,
            cfg.remote_ip,
            cfg.local_ip,
            1,
            TcpHeader {
                src_port: cfg.remote_port,
                dst_port: cfg.local_port,
                seq,
                ack,
                flags,
                window,
            },
            data,
            &mut bytes,
        )
        .unwrap();
        bytes.truncate(n);
        bytes
    }

    // Let each caller send its SYN before either peer answers. Observe the
    // sequence number on the wire, independently of the stream's state.
    fn start(stream: &mut TcpStream) -> u32 {
        let mut expected = None;
        let done = stream.run(
            StreamCall::Connect,
            1,
            |tx, _, _| {
                if let Some(tx) = tx {
                    let (_, _, h, _) = decode_tcp_eth_frame(tx)?;
                    assert_eq!(h.flags, TCP_SYN);
                    assert!(expected.replace(h.seq.wrapping_add(1)).is_none());
                }
                Ok(None)
            },
            &mut AllocBudget::unlimited(),
        );
        assert_eq!(done, Err(StreamError::TimedOut));
        expected.unwrap()
    }

    fn free_turn(now_ms: u64) -> StreamTurn {
        StreamTurn {
            now_ms,
            receive: StreamPoll::Wait,
            patience_ms: 60_000,
        }
    }

    fn open_with_window(
        cfg: L2LinkConfig,
        window: u16,
        sockets: &mut SocketRx<'_>,
        budget: &mut AllocBudget,
    ) -> (TcpStream, u32) {
        open_from(cfg, 8, window, sockets, budget)
    }

    // The peer's SYN has the number `first`.
    fn open_from(
        cfg: L2LinkConfig,
        first: u32,
        window: u16,
        sockets: &mut SocketRx<'_>,
        budget: &mut AllocBudget,
    ) -> (TcpStream, u32) {
        let mut stream = TcpStream::new(cfg);
        stream.register(sockets.tcp, budget).unwrap();
        let ack = start(&mut stream);
        let frame = peer_window(cfg, TCP_SYN | TCP_ACK, first, ack, &[], window);
        assert_eq!(sockets.deliver(&frame, None, budget), Routed::Taken);
        stream
            .run_shared(
                StreamCall::Connect,
                free_turn(100),
                sockets,
                |_, _, _| Ok(None),
                budget,
            )
            .unwrap();
        assert!(!stream.opening());
        assert_eq!(stream.takes_more(), window != 0);
        (stream, ack)
    }

    #[test]
    fn fos_p3cu_a_queued_byte_probes_closed_credit_without_duplicate_delivery() {
        let cfg = link(4032);
        let budget = &mut AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, seq) = open_with_window(cfg, 0, &mut sockets, budget);
        let mut wire = Vec::new();
        let mut submitted = 0;
        // Only the first probe consumes a byte from the caller. The peer
        // repeats ACK 0, then opens its window on the retransmission.
        let pending = b"-window\n";
        for (now, grant, count, writable) in [
            (200, None, 0, false),
            (399, None, 0, false),
            (400, None, 1, false),
            (401, Some((0, 0)), 0, false),
            (599, None, 0, false),
            (600, None, 0, false),
            (601, Some((1, 4096)), 0, true),
            (602, None, 7, true),
            (603, Some((8, 4096)), 0, true),
        ] {
            if let Some((ack, room)) = grant {
                let update = peer_window(cfg, TCP_ACK, 9, seq.wrapping_add(ack), &[], room);
                assert_eq!(sockets.deliver(&update, None, budget), Routed::Taken);
            }
            let call = if submitted == 0 || now == 602 {
                StreamCall::Send(&pending[submitted..])
            } else {
                StreamCall::Room
            };
            let got = stream.run_shared(
                call,
                free_turn(now),
                &mut sockets,
                |tx, _, _| {
                    if let Some(frame) = tx {
                        let (_, _, header, data) = decode_tcp_eth_frame(frame)?;
                        if !data.is_empty() {
                            wire.push((now, header.seq.wrapping_sub(seq), data.to_vec()));
                        }
                    }
                    Ok(None)
                },
                budget,
            );
            assert_eq!(got, Ok(count), "at {now} ms");
            submitted += got.unwrap();
            assert_eq!(stream.takes_more(), writable, "at {now} ms");
        }
        assert_eq!(submitted, pending.len());
        assert_eq!(
            wire,
            [
                (400, 0, b"-".to_vec()),
                (600, 0, b"-".to_vec()),
                (602, 1, b"window\n".to_vec())
            ]
        );
        assert!(!stream.unacknowledged());
        stream.unregister(sockets.tcp);
    }

    #[test]
    fn fos_p3cu_a_partial_send_resumes_at_the_same_byte_after_a_window_probe() {
        let cfg = link(4031);
        let budget = &mut AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, seq) = open_with_window(cfg, 5, &mut sockets, budget);
        let at = |i| seq.wrapping_add(i);
        let mut writes = Vec::new();
        let mut probes = Vec::new();
        for (now, credit, call, expected, writable) in [
            (200, None, StreamCall::Send(b"hello-window\n"), 5, false),
            (201, Some(0), StreamCall::Room, 0, false),
            (399, None, StreamCall::Room, 0, false),
            (400, None, StreamCall::Room, 0, false),
            (401, Some(8), StreamCall::Room, 0, true),
            (402, None, StreamCall::Send(b"-window\n"), 8, false),
        ] {
            if let Some(credit) = credit {
                let update = peer_window(cfg, TCP_ACK, 9, at(5), &[], credit);
                assert_eq!(sockets.deliver(&update, None, budget), Routed::Taken);
            }
            let got = stream.run_shared(
                call,
                free_turn(now),
                &mut sockets,
                |tx, _, _| {
                    if let Some(frame) = tx {
                        let (_, _, tcp, payload) = decode_tcp_eth_frame(frame)?;
                        if payload.is_empty() {
                            if tcp.seq == at(4) {
                                assert_eq!(tcp.flags, TCP_ACK);
                                probes.push(now);
                            }
                        } else {
                            writes.push((tcp.seq, payload.to_vec()));
                        }
                    }
                    Ok(None)
                },
                budget,
            );
            assert_eq!(got, Ok(expected), "turn {now}");
            assert_eq!(stream.takes_more(), writable, "turn {now}");
        }
        assert_eq!(probes, [400]);
        assert_eq!(
            writes,
            [(seq, b"hello".to_vec()), (at(5), b"-window\n".to_vec())]
        );
        let ack = peer_window(cfg, TCP_ACK, 9, at(13), &[], 4096);
        assert_eq!(sockets.deliver(&ack, None, budget), Routed::Taken);
        let got = stream.run_shared(
            StreamCall::Room,
            free_turn(403),
            &mut sockets,
            |_, _, _| Ok(None),
            budget,
        );
        assert_eq!(got, Ok(0));
        assert!(stream.takes_more() && !stream.unacknowledged());
        stream.unregister(sockets.tcp);
        assert!(matches!(
            sockets.deliver(&ack, None, budget),
            Routed::Reset(_)
        ));
    }

    #[test]
    fn fos_p3cu_an_oversized_segment_cannot_retire_a_write_or_enter_the_queue() {
        let cfg = link(4032);
        let budget = &mut AllocBudget::unlimited();
        let mut ep = TcpEndpoint::resume_established(
            cfg.local_ip,
            cfg.local_port,
            cfg.remote_ip,
            cfg.remote_port,
            100,
            100,
            9,
            false,
        );
        ep.send_data(b"x", 0, budget).unwrap();
        let mut reply = TcpSegment {
            hdr: TcpHeader {
                src_port: cfg.remote_port,
                dst_port: cfg.local_port,
                seq: 10,
                ack: 101,
                flags: TCP_ACK | TCP_FIN,
                window: 4096,
            },
            payload: [1; 128],
            len: 129,
        };
        let short = &mut AllocBudget::fail_from(1);
        assert_eq!(
            ep.on_segment(&reply, 1, short),
            Err(NetError::OversizedLength)
        );
        assert_eq!((ep.snd_una, ep.rcv_nxt, short.allocations), (100, 9, 0));
        assert!(ep.ooo_queue.is_empty());
        // A full-sized in-order segment can acknowledge the same write.
        reply.hdr.seq = 9;
        reply.len = reply.payload.len();
        let ack = ep.on_segment(&reply, 2, budget).unwrap().unwrap();
        assert_eq!((ep.snd_una, ack.hdr.ack), (101, 138));
        assert_eq!(ep.delivered_bytes(), &reply.payload);
    }

    #[test]
    fn fos_p3cu_filling_the_gap_keeps_the_fin_even_when_its_bytes_are_duplicates() {
        let cfg = link(4032);
        for first in [9u32, u32::MAX - 4] {
            for shut in [false, true] {
                // A retransmission covers part, all, or more than all
                // of the last three bytes that arrived with the FIN.
                for (fill, queued) in [(3, false), (5, false), (6, false), (7, false), (2, true)] {
                    let budget = &mut AllocBudget::unlimited();
                    let mut ep = TcpEndpoint::resume_established(
                        cfg.local_ip,
                        cfg.local_port,
                        cfg.remote_ip,
                        cfg.remote_port,
                        100,
                        100,
                        first,
                        false,
                    );
                    if shut {
                        ep.close(0, budget).unwrap();
                    }
                    let ack = ep.snd_nxt;
                    let mut send = |ep: &mut TcpEndpoint, at: u32, flags, data: &[u8]| {
                        let frame = peer(cfg, TCP_ACK | flags, first.wrapping_add(at), ack, data);
                        let (_, _, h, bytes) = decode_tcp_eth_frame(&frame).unwrap();
                        ingest_large_tcp_payload(ep, h, bytes, 1, budget)
                            .unwrap()
                            .unwrap()
                            .hdr
                            .ack
                    };
                    if queued {
                        // An earlier arrival in the queue spans the end.
                        assert_eq!(send(&mut ep, 2, 0, b"cdef!"), first);
                    }
                    assert_eq!(send(&mut ep, 3, TCP_FIN, b"def"), first);
                    assert!(ep.delivered_bytes().is_empty());
                    let end = first.wrapping_add(7);
                    assert_eq!(send(&mut ep, 0, 0, &b"abcdef!"[..fill]), end);
                    assert_eq!(ep.delivered_bytes(), b"abcdef");
                    let terminal = if shut {
                        TcpState::Closed
                    } else {
                        TcpState::CloseWait
                    };
                    assert_eq!(ep.state, terminal);
                    assert_eq!(send(&mut ep, 3, TCP_FIN, b"def"), end);
                    assert_eq!(ep.delivered_bytes(), b"abcdef");
                    assert!(ep.ooo_queue.is_empty());
                }
            }
        }
    }

    #[test]
    fn fos_p3cu_the_final_drain_reports_a_refused_receive_allocation() {
        let cfg = link(4032);
        let budget = &mut AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, ack) = open_with_window(cfg, 4096, &mut sockets, budget);
        let data = peer(cfg, TCP_ACK | TCP_FIN, 9, ack, b"reply");
        // Room is already available. Only the final window update drains
        // this frame. Fund the two scratch frames but no receive storage.
        for refused in [true, false] {
            assert_eq!(sockets.deliver(&data, None, budget), Routed::Taken);
            let mut short = AllocBudget::fail_from(3);
            let result = stream.run_shared(
                StreamCall::Room,
                free_turn(200),
                &mut sockets,
                |_, _, _| Ok(None),
                if refused { &mut short } else { budget },
            );
            if refused {
                assert_eq!(short.allocations, 3);
                assert_eq!(result, Err(StreamError::Net(NetError::OutOfMemory)));
                assert_eq!(stream.ep.rcv_nxt, 9);
                assert!(stream.ready().is_empty() && !stream.at_end());
            } else {
                assert_eq!(result, Ok(0));
                assert_eq!(stream.ep.rcv_nxt, 15);
                assert_eq!(stream.ready(), b"reply");
                assert!(stream.ended());
            }
        }
    }

    #[test]
    fn fos_p3cu_the_final_ack_releases_the_upload_queue() {
        let cfg = link(4032);
        let first = u32::MAX - 2047;
        let end = first.wrapping_add(4096);
        let mut ack = TcpSegment {
            hdr: TcpHeader {
                src_port: cfg.remote_port,
                dst_port: cfg.local_port,
                seq: 101,
                ack: end,
                flags: TCP_ACK,
                window: 4096,
            },
            payload: [0; 128],
            len: 0,
        };
        for peer_done in [true, false] {
            let budget = &mut AllocBudget::unlimited();
            let mut sender = TcpEndpoint::resume_established(
                cfg.local_ip,
                cfg.local_port,
                cfg.remote_ip,
                cfg.remote_port,
                first,
                first,
                101,
                peer_done,
            );
            sender.set_initial_cwnd(4096);
            for byte in 0..32 {
                sender.send_data(&[byte; 128], 0, budget).unwrap();
            }
            // The data ACK clears every segment but leaves room to send
            // the FIN without asking the heap for another allocation.
            ack.hdr.ack = end;
            let short = &mut AllocBudget::fail_from(1);
            assert_eq!(sender.on_segment(&ack, 1, short), Ok(None));
            let fin = sender.close(2, short).unwrap();
            assert_eq!((fin.hdr.seq, fin.hdr.flags), (end, TCP_FIN | TCP_ACK));
            assert_eq!(short.allocations, 0);
            // Neither a duplicate nor an ACK beyond the FIN pays for it.
            for invalid in [end, end + 2] {
                ack.hdr.ack = invalid;
                assert_eq!(sender.on_segment(&ack, 3, short), Ok(None));
                assert_eq!(sender.bytes_in_flight(), 1);
            }
            assert_eq!(sender.on_timer(202, budget), Ok(Some(fin)));
            ack.hdr.ack = end + 1;
            assert_eq!(sender.on_segment(&ack, 203, short), Ok(None));
            assert_eq!(sender.bytes_in_flight(), 0);
            assert_eq!(sender.on_timer(603, short), Ok(None));
            assert_eq!(short.allocations, 0);
            assert_eq!(sender.sent_queue.capacity(), 0);
            if !peer_done {
                // The client still has the whole download ahead of it.
                let mut reply = ack;
                reply.payload[..4].copy_from_slice(b"echo");
                reply.len = 4;
                let got = sender.on_segment(&reply, 604, budget).unwrap().unwrap();
                assert_eq!(got.hdr.ack, 105);
                assert_eq!(sender.delivered_bytes(), b"echo");
                assert_eq!(sender.sent_queue.capacity(), 0);
            }
        }
    }

    #[test]
    fn fos_rhdgw_window_updates_do_not_request_a_second_copy() {
        let cfg = link(4020);
        let budget = &mut AllocBudget::unlimited();
        let mut sender = TcpEndpoint::resume_established(
            cfg.local_ip,
            cfg.local_port,
            cfg.remote_ip,
            cfg.remote_port,
            u32::MAX - 2,
            u32::MAX - 2,
            101,
            false,
        );
        let mut ack = TcpSegment {
            hdr: TcpHeader {
                src_port: cfg.remote_port,
                dst_port: cfg.local_port,
                seq: sender.rcv_nxt,
                ack: sender.snd_una,
                flags: TCP_ACK,
                window: 4096,
            },
            payload: [0; 128],
            len: 0,
        };
        assert!(sender.on_segment(&ack, 0, budget).unwrap().is_none());
        let first = sender.send_data(b"eight!", 1, budget).unwrap();
        for window in [0, 4096, 0, 4096, 2048, 4096] {
            ack.hdr.window = window;
            assert!(sender.on_segment(&ack, 2, budget).unwrap().is_none());
        }
        assert_eq!((sender.dup_ack_count, sender.fast_retransmit_count), (0, 0));
        for n in 1..=2 {
            assert!(sender.on_segment(&ack, 3, budget).unwrap().is_none());
            assert_eq!(sender.dup_ack_count, n);
        }
        let retry = sender.on_segment(&ack, 4, budget).unwrap().unwrap();
        assert_eq!(retry.hdr.seq, first.hdr.seq);
        assert_eq!(retry.payload_slice(), b"eight!");
        assert_eq!(
            (sender.fast_retransmit_count, sender.retransmit_count),
            (1, 0)
        );
    }

    #[test]
    fn fos_6ne5g_an_inbox_is_not_a_readable_edge() {
        let cfg = link(4021);
        let budget = &mut AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, ack) = open_with_window(cfg, 4096, &mut sockets, budget);
        let id = stream.inbox().unwrap();
        let listener = sockets
            .tcp
            .listen((cfg.local_ip, cfg.local_port), budget)
            .unwrap();
        assert_eq!(stream.received(), 9);
        for (seq, flags, bytes, expected) in [
            (9, TCP_ACK, &b"abc"[..], 12),
            (12, TCP_ACK, b"", 12),
            (9, TCP_ACK, b"abc", 12),
            // A second arrival while all three earlier bytes are unread.
            (12, TCP_ACK, b"de", 14),
            (14, TCP_ACK | TCP_FIN, b"", 15),
        ] {
            let frame = peer(cfg, flags, seq, ack, bytes);
            assert_eq!(sockets.deliver(&frame, None, budget), Routed::Taken);
            assert!(sockets.tcp.is_waiting(id));
            assert!(!sockets.tcp.is_waiting(listener));
            let mut turn = free_turn(101);
            turn.receive = StreamPoll::None;
            stream
                .run_shared(
                    StreamCall::Receive,
                    turn,
                    &mut sockets,
                    |_, _, how| {
                        assert_eq!(how, Receive::None);
                        Ok(None)
                    },
                    budget,
                )
                .unwrap();
            assert_eq!(stream.received(), expected);
            assert!(!sockets.tcp.is_waiting(id));
        }
        assert_eq!(stream.ready(), b"abcde");
        stream.consume(3);
        assert_eq!(stream.received(), 15);
        assert_eq!(stream.ready(), b"de");
        assert!(stream.ended());
        stream.unregister(sockets.tcp);
        assert_eq!(stream.inbox(), None);
        assert!(!sockets.tcp.is_waiting(id));
    }

    #[test]
    fn fos_6ne5g_only_delivery_or_refusal_advances_the_socket() {
        let cfg = link(4021);
        let ip = cfg.local_ip;
        let destination = (ip, 4022);
        let table = &mut DatagramTable::new();
        let budget = &mut AllocBudget::unlimited();
        let (from, to) = (table.open().unwrap(), table.open().unwrap());
        table
            .bind(from, (ip, cfg.local_port), || unreachable!())
            .unwrap();
        table.bind(to, destination, || unreachable!()).unwrap();
        assert_eq!(table.arrivals(to), Ok(0));
        for (n, bytes) in [b"one".as_slice(), b"", b"one"].into_iter().enumerate() {
            assert_eq!(
                table.pass(from, ip, destination, bytes, budget),
                Ok(Delivered::Waits(to))
            );
            assert_eq!(table.arrivals(to), Ok(n as u64 + 1));
        }
        let first = table.take(to).unwrap().unwrap();
        assert_eq!(first.payload, b"one");
        table.put_back(to, first).unwrap();
        assert_eq!(table.arrivals(to), Ok(3));
        assert_eq!(
            table.pass(from, ip, destination, b"oom", &mut AllocBudget::fail_on(1)),
            Ok(Delivered::Dropped)
        );
        assert_eq!(table.arrivals(to), Ok(3));
        for _ in 3..DATAGRAMS_WAITING {
            assert_eq!(
                table.pass(from, ip, destination, b"x", budget),
                Ok(Delivered::Waits(to))
            );
        }
        assert_eq!(
            table.pass(from, ip, destination, b"full", budget),
            Ok(Delivered::Dropped)
        );
        assert_eq!(table.arrivals(to), Ok(DATAGRAMS_WAITING as u64));
        table.close(to).unwrap();
        assert_eq!(table.arrivals(to), Err(DatagramError::NoSocket));
        assert_eq!(table.arrivals(from), Ok(0));
        // An unconnected sender sees no refusal. A connected one sees
        // both even though the error itself can be taken only once.
        assert_eq!(
            table.pass(from, ip, destination, b"x", budget),
            Ok(Delivered::Elsewhere)
        );
        assert_eq!(table.arrivals(from), Ok(0));
        table
            .connect(from, destination, ip, || unreachable!())
            .unwrap();
        for n in [1, 2] {
            assert_eq!(
                table.pass(from, ip, destination, b"x", budget),
                Ok(Delivered::Elsewhere)
            );
            assert_eq!(table.arrivals(from), Ok(n));
        }
        assert_eq!(table.take_refusal(from), Ok(true));
        assert_eq!(table.take_refusal(from), Ok(false));
        let mut error = [0; 64];
        let far = (cfg.remote_ip, cfg.remote_port);
        table.connect(from, far, ip, || unreachable!()).unwrap();
        let n = encode_icmp_error(
            3,
            3,
            PROTO_UDP,
            ip,
            far.0,
            cfg.local_port,
            far.1,
            &mut error,
        )
        .unwrap();
        for count in [3, 4] {
            assert_eq!(
                table.deliver_refusal(ip, &error[..n]),
                Delivered::Waits(from)
            );
            assert_eq!(table.arrivals(from), Ok(count));
        }
        let fresh = table.open().unwrap();
        assert_eq!(table.arrivals(fresh), Ok(0));
    }

    #[test]
    fn fos_82bch_an_empty_wait_leaves_a_late_frame_on_the_card() {
        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, seq) = open_with_window(cfg, 4096, &mut sockets, &mut budget);
        let mut wire = None;
        for now in [200, 201] {
            let mut polls = Vec::new();
            let mut windows = Vec::new();
            stream
                .run_shared(
                    StreamCall::Receive,
                    free_turn(now),
                    &mut sockets,
                    |tx, rx, how| {
                        if let Some(frame) = tx {
                            windows.push(decode_tcp_eth_frame(frame)?.2.window);
                        }
                        if how == Receive::None {
                            return Ok(None);
                        }
                        polls.push(how);
                        if now == 200 && polls.len() == 1 {
                            // An arrival just after the last empty poll.
                            wire = Some(peer(cfg, TCP_ACK, 9, seq, b"late"));
                            return Ok(None);
                        }
                        Ok(wire.take().map(|frame| {
                            rx[..frame.len()].copy_from_slice(&frame);
                            frame.len()
                        }))
                    },
                    &mut budget,
                )
                .unwrap();
            assert!(windows[0] > 0);
            assert_eq!(windows.last(), Some(&0));
            if now == 200 {
                assert_eq!(polls, [Receive::Wait]);
                assert!(wire.is_some() && stream.ready().is_empty());
            } else {
                assert_eq!(polls[0], Receive::Wait);
                assert!(polls[1..].iter().all(|how| *how == Receive::Look));
                assert!(wire.is_none());
                assert_eq!(stream.ready(), b"late");
            }
        }
    }

    #[test]
    fn fos_82bch_a_retry_does_not_swallow_the_next_ack() {
        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut stream, seq) = open_with_window(cfg, 4096, &mut sockets, &mut budget);
        // All data is acknowledged, but we have not yet sent the FIN.
        assert!(!stream.unacknowledged() && !stream.finish_acknowledged());
        let mut sent = Vec::new();
        let mut acknowledged = Vec::new();
        let mut wire = VecDeque::new();
        for now in [200, 400, 401] {
            if now == 400 {
                // A duplicate ACK, then the peer's only acknowledgement of
                // our FIN. A send with no reader must leave that ACK alone.
                wire.push_back(peer(cfg, TCP_ACK, 9, seq, &[]));
                wire.push_back(peer(cfg, TCP_ACK | TCP_FIN, 9, seq.wrapping_add(1), &[]));
            }
            stream
                .run_shared(
                    StreamCall::Close,
                    free_turn(now),
                    &mut sockets,
                    |tx, rx, how| {
                        if let Some(frame) = tx {
                            let h = decode_tcp_eth_frame(frame)?.2;
                            if h.flags & TCP_FIN != 0 {
                                sent.push((now, h.seq));
                            } else if h.ack == 10 {
                                acknowledged.push(h.seq);
                            }
                        }
                        if how == Receive::None {
                            return Ok(None);
                        }
                        Ok(wire.pop_front().map(|frame| {
                            rx[..frame.len()].copy_from_slice(&frame);
                            frame.len()
                        }))
                    },
                    &mut budget,
                )
                .unwrap();
            if now == 200 {
                assert!(stream.unacknowledged() && !stream.finish_acknowledged());
                // The ACK number covers the FIN, but the segment itself is outside
                // the receive window. Keep the timer and the peer's previous grant.
                let grant = stream.send_edge;
                let edge = 9 + STREAM_WINDOW as u32;
                let after = seq.wrapping_add(1);
                for (start, bytes) in [(8, &b""[..]), (8, b"x"), (edge + 3, b""), (edge, b"x")] {
                    let frame = peer_window(cfg, TCP_ACK, start, after, bytes, 0);
                    let reply = stream
                        .on_frame(StreamInput::Raw(frame.len()), &frame, &mut budget)
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        (reply.hdr.flags, reply.hdr.seq, reply.hdr.ack),
                        (TCP_ACK, after, 9)
                    );
                    assert!(
                        !stream.finish_acknowledged(),
                        "seq {start}, bytes {bytes:?}"
                    );
                    assert_eq!(stream.retransmit_at_ms(), Some(400));
                    assert_eq!(stream.send_edge, grant);
                }
            }
        }
        assert_eq!(sent, [(200, seq), (400, seq)]);
        assert!(wire.is_empty());
        assert!(stream.ended() && !stream.unacknowledged());
        assert!(stream.finish_acknowledged());
        assert_eq!(acknowledged, [seq.wrapping_add(1)]);
    }

    #[test]
    fn fos_p3cu_an_ack_counts_only_in_a_segment_that_the_window_holds() {
        let cfg = link(4034);
        let budget = &mut AllocBudget::unlimited();
        let edge = 9 + STREAM_WINDOW as u32;
        let full = [b'.'; 1024];
        // One number inside the window is enough, and a FIN has one. With the room used up the number that is due next
        // still counts: a peer that probes the closed window acknowledges as well. Its bare ACKs come from the edge
        // when it has filled the window, from one further after a probe, and from two if its FIN followed that.
        let rows = [
            (false, 7, &b"xy"[..], 0, false),
            (false, 8, b"", 0, false),
            (false, 8, b"", TCP_FIN, false),
            (false, edge, b"", TCP_FIN, false),
            (false, edge, b"x", 0, false),
            (false, 9, b"", 0, true),
            (false, 9, b"x", 0, true),
            (false, 8, b"xy", 0, true),
            (false, 8, b"x", TCP_FIN, true),
            // The second time the first missing byte lies before the 0 and the edge behind it.
            (false, 10, b"", 0, true),
            (false, 10, b"x", 0, true),
            (false, edge - 1, b"", 0, true),
            (false, edge - 1, b"x", 0, true),
            (false, edge, b"", 0, true),
            (false, edge + 2, b"", 0, true),
            (false, edge + 3, b"", 0, false),
            (true, edge - 1, b"x", 0, false),
            (true, edge - 1, b"xy", 0, true),
            (true, edge, b"", 0, true),
            (true, edge, b"x", 0, true),
            (true, edge + 1, b"", 0, true),
            (true, edge + 1, b"x", 0, false),
            (true, edge + 2, b"", 0, true),
            (true, edge + 3, b"", 0, false),
        ];
        // The second time the numbers start again from 0 in the middle of the window.
        for (shift, (is_full, start, bytes, flags, counts)) in [0, u32::MAX - 8_000]
            .into_iter()
            .flat_map(|shift| rows.map(|row| (shift, row)))
        {
            let mut sockets = SocketRx {
                own: (cfg.local_mac, cfg.local_ip),
                tcp: &mut TcpTable::default(),
                datagrams: &mut DatagramTable::new(),
            };
            let first = shift.wrapping_add(8);
            let (mut stream, seq) = open_from(cfg, first, 4096, &mut sockets, budget);
            stream
                .run_shared(
                    StreamCall::Finish,
                    free_turn(200),
                    &mut sockets,
                    |_, _, _| Ok(None),
                    budget,
                )
                .unwrap();
            let mut take = |stream: &mut TcpStream, flags: u8, at: u32, ack: u32, bytes: &[u8]| {
                let frame = peer(cfg, TCP_ACK | flags, shift.wrapping_add(at), ack, bytes);
                stream
                    .on_frame(StreamInput::Raw(frame.len()), &frame, budget)
                    .unwrap()
            };
            if is_full {
                for at in (9..edge).step_by(full.len()) {
                    take(&mut stream, 0, at, seq, &full);
                }
                assert_eq!(stream.room(), 0);
            }
            assert!(stream.unacknowledged());
            let answer = take(&mut stream, flags, start, seq.wrapping_add(1), bytes);
            let case = (shift, is_full, start, bytes, flags);
            assert_eq!(stream.finish_acknowledged(), counts, "{case:?}");
            // Two sides that both miss bytes must not go on answering each other's bare ACKs.
            let bare = bytes.is_empty() && flags == 0;
            assert_eq!(answer.is_none(), counts && bare, "{case:?}");
            // The bytes without room stay outside, also of a segment that counts.
            assert!(stream.ready().len() <= STREAM_WINDOW, "{case:?}");
        }

        // The same holds for the acknowledgement that ends the handshake of a listener.
        for (start, counts) in [(8, false), (edge + 3, false), (9, true)] {
            let hello = peer(cfg, TCP_SYN, 8, 0, &[]);
            let own = (cfg.local_mac, cfg.local_ip);
            let mut stream = TcpStream::asked_for(&hello, own, cfg.local_port, 1, budget)
                .unwrap()
                .unwrap();
            let mut seq = None;
            let done = stream.run(
                StreamCall::Connect,
                1,
                |tx, _, _| {
                    if let Some(tx) = tx {
                        let header = decode_tcp_eth_frame(tx)?.2;
                        assert_eq!((header.flags, header.ack), (TCP_SYN | TCP_ACK, 9));
                        assert!(seq.replace(header.seq).is_none());
                    }
                    Ok(None)
                },
                budget,
            );
            assert_eq!(done, Err(StreamError::TimedOut));
            let frame = peer(cfg, TCP_ACK, start, seq.unwrap().wrapping_add(1), &[]);
            stream
                .on_frame(StreamInput::Raw(frame.len()), &frame, budget)
                .unwrap();
            assert_eq!(!stream.opening(), counts, "{start}");
        }
    }

    #[test]
    fn fos_82bch_only_an_unanswered_write_or_window_probe_exhausts_patience() {
        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        // The peer says nothing, or something that the window does not hold, or that it still has no room. Only the
        // last one shows that it is there.
        for (said, answering) in [
            (None, false),
            (Some((399, 8)), false),
            (Some((60_199, 9)), true),
        ] {
            let (mut stream, seq) = open_with_window(cfg, 0, &mut sockets, &mut budget);
            let mut probes = Vec::new();
            for now in [200, 200, 399, 400, 599, 600, 60_199, 60_200] {
                if let Some((at, number)) = said
                    && now == at
                {
                    let shut = peer_window(cfg, TCP_ACK, number, seq, &[], 0);
                    assert_eq!(sockets.deliver(&shut, None, &mut budget), Routed::Taken);
                }
                let got = stream.run_shared(
                    StreamCall::Room,
                    free_turn(now),
                    &mut sockets,
                    |tx, _, _| {
                        if let Some(frame) = tx {
                            let h = decode_tcp_eth_frame(frame)?.2;
                            if h.seq == seq.wrapping_sub(1) {
                                assert_eq!(h.flags, TCP_ACK);
                                probes.push(now);
                            }
                        }
                        Ok(None)
                    },
                    &mut budget,
                );
                if now == 60_200 && !answering {
                    assert_eq!(got, Err(StreamError::TimedOut));
                    assert!(stream.was_reset());
                } else {
                    assert_eq!(got, Ok(0));
                    assert!(!stream.takes_more() && !stream.was_reset());
                }
            }
            assert_eq!(probes, [400, 600, 60_199]);
            if answering {
                let open = peer(cfg, TCP_ACK, 9, seq, &[]);
                assert_eq!(sockets.deliver(&open, None, &mut budget), Routed::Taken);
                stream
                    .run_shared(
                        StreamCall::Room,
                        free_turn(120_198),
                        &mut sockets,
                        |_, _, _| Ok(None),
                        &mut budget,
                    )
                    .unwrap();
                assert!(stream.takes_more());
            }
            stream.unregister(sockets.tcp);
        }

        let (mut stream, seq) = open_with_window(cfg, 4096, &mut sockets, &mut budget);
        let mut transmissions = Vec::new();
        for now in [
            200, 60_200, 120_000, 120_199, 120_200, 120_599, 120_600, 121_399, 121_400, 180_000,
        ] {
            if now == 120_599 {
                // The window does not hold this number, so neither the acknowledgement counts nor does the pause
                // before the next copy begin again at its shortest.
                let old = peer(cfg, TCP_ACK, 8, seq.wrapping_add(4), &[]);
                assert_eq!(sockets.deliver(&old, None, &mut budget), Routed::Taken);
            }
            let call = if now == 120_000 {
                StreamCall::Send(b"test")
            } else {
                StreamCall::Receive
            };
            let result = stream.run_shared(
                call,
                free_turn(now),
                &mut sockets,
                |tx, _, _| {
                    if let Some(frame) = tx {
                        let (_, _, header, data) = decode_tcp_eth_frame(frame)?;
                        if !data.is_empty() {
                            assert_eq!(data, b"test");
                            transmissions.push((now, header.seq));
                        }
                    }
                    Ok(None)
                },
                &mut budget,
            );
            match now {
                120_000 => assert_eq!(result, Ok(4)),
                180_000 => assert_eq!(result, Err(StreamError::TimedOut)),
                _ => assert_eq!(result, Ok(0)),
            }
        }
        assert_eq!(
            transmissions,
            [
                (120_000, seq),
                (120_200, seq),
                (120_600, seq),
                (121_400, seq)
            ]
        );
    }

    #[test]
    fn fos_82bch_a_busy_card_and_eight_processes_have_the_same_deadlines() {
        use crate::cx::LabelSet;
        use crate::gateway::Personality;
        use crate::process::{
            MAPPING_BYTES, ProcessManager, ProcessMapping, SpawnParent, SpawnSpec,
        };
        use crate::{ROOT_REGION, RegionOutcome};

        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        // Negative control. The old caller advanced 50 ms on every quiet
        // step, so it retransmitted even if the clock had never moved.
        let mut old = TcpStream::new(cfg);
        let mut copies = 0;
        for _ in 0..5 {
            assert_eq!(
                old.run(
                    StreamCall::Connect,
                    1,
                    |tx, _, _| {
                        copies += usize::from(tx.is_some());
                        Ok(None)
                    },
                    &mut budget
                ),
                Err(StreamError::TimedOut)
            );
        }
        assert_eq!(copies, 2);

        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let other = link(4022);
        let listener = sockets
            .tcp
            .listen((other.local_ip, other.local_port), &mut budget)
            .unwrap();
        let noise = peer(other, TCP_SYN, 77, 0, &[]);
        for runnable in [1, 8] {
            for busy in [false, true] {
                let mut processes = ProcessManager::try_new(ROOT_REGION, &mut budget).unwrap();
                let label = LabelSet::new(1, 0xff, 1, 1);
                let mut ready = VecDeque::new();
                for id in 1..=runnable {
                    let spec = SpawnSpec {
                        executable_digest: id as u64,
                        executable_sealed: true,
                        depot_admitted: true,
                        personality: Personality::Linux,
                        isolation_domain: 1,
                        parent: SpawnParent::CallerRegion(ROOT_REGION),
                        spawner_label: label,
                        derived_cx_label: label,
                        args_label: label,
                        handles: &[],
                        mappings: &[ProcessMapping {
                            va: 4096,
                            backing_id: id as u64,
                            wipe_on_clone: false,
                            no_dump: false,
                            is_alias_of_wipe: false,
                            bytes: [0; MAPPING_BYTES],
                        }],
                        deadline_ns: u64::MAX,
                        cancelled: false,
                    };
                    ready.push_back(processes.process_spawn(&spec, &mut budget).unwrap());
                }
                let client = ready[0];
                let mut stream = TcpStream::new(cfg);
                stream.register(sockets.tcp, &mut budget).unwrap();
                let mut copies = Vec::new();
                let mut sequence = None;
                // Same clock origin, but the process runs every eighth
                // quantum in the second schedule. Polling again at the
                // same time must never spend time.
                for elapsed in core::iter::repeat_n(0, 8 * runnable).chain((0..=60_000).step_by(25))
                {
                    let now_ms = 48_000 + elapsed;
                    processes.advance_clock(now_ms * 1_000_000);
                    let pid = ready.pop_front().unwrap();
                    let alone = ready.is_empty();
                    ready.push_back(pid);
                    if pid != client {
                        let own = processes.process(pid).unwrap().mappings.as_slice()[0];
                        processes
                            .write_mapping_bytes(pid, 0, own.bytes[0].wrapping_add(1))
                            .unwrap();
                        continue;
                    }
                    let turn = StreamTurn {
                        receive: if alone {
                            StreamPoll::Wait
                        } else {
                            StreamPoll::Once
                        },
                        ..free_turn(now_ms)
                    };
                    let (mut looks, mut waits) = (0, 0);
                    let done = stream.run_shared(
                        StreamCall::Connect,
                        turn,
                        &mut sockets,
                        |tx, rx, how| {
                            if let Some(frame) = tx {
                                let (_, _, h, payload) = decode_tcp_eth_frame(frame)?;
                                assert_eq!(
                                    (h.flags, h.src_port, payload),
                                    (TCP_SYN, cfg.local_port, &[][..])
                                );
                                assert_eq!(*sequence.get_or_insert(h.seq), h.seq);
                                copies.push(elapsed);
                            }
                            if how == Receive::None {
                                return Ok(None);
                            }
                            looks += 1;
                            waits += usize::from(how == Receive::Wait);
                            if busy {
                                rx[..noise.len()].copy_from_slice(&noise);
                                Ok(Some(noise.len()))
                            } else {
                                Ok(None)
                            }
                        },
                        &mut budget,
                    );
                    if elapsed < 60_000 {
                        assert_eq!(done, Ok(0));
                        assert!(stream.opening());
                        if runnable == 8 {
                            assert_eq!((looks, waits), (1, 0));
                        } else {
                            assert_eq!(waits, 1);
                        }
                    } else {
                        assert_eq!(done, Err(StreamError::TimedOut));
                        assert_eq!(looks, 0);
                    }
                }
                assert_eq!(
                    copies,
                    [0, 200, 600, 1_400, 3_000, 6_200, 12_600, 25_400, 51_000]
                );
                stream.unregister(sockets.tcp);
                for pid in ready {
                    // All seven computing processes got the eight initial
                    // turns and 300 quanta, without touching the client's page.
                    let byte = if pid == client { 0 } else { 52 };
                    let page = processes.process(pid).unwrap().mappings.as_slice()[0];
                    assert_eq!(page.bytes, [byte; MAPPING_BYTES]);
                    processes.exit_process(pid, RegionOutcome::Ok, 0).unwrap();
                }
                assert_eq!(processes.open_region_count(), 1);
                processes.verify_invariants().unwrap();
            }
        }
        assert!(!sockets.tcp.receiver(listener).unwrap().waiting.is_empty());
    }

    #[test]
    fn fos_82bch_a_listener_looks_once_and_times_its_first_answer_from_dispatch() {
        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let id = sockets
            .tcp
            .listen((cfg.local_ip, cfg.local_port), &mut budget)
            .unwrap();
        let turn = StreamTurn {
            receive: StreamPoll::Once,
            ..free_turn(45_000)
        };
        // Without runnable competition the search still cannot wait or
        // read a ninth descriptor. A request for a neighbour is preserved.
        let other = sockets
            .tcp
            .listen((cfg.local_ip, 4022), &mut budget)
            .unwrap();
        let ready = StreamTurn {
            receive: StreamPoll::Ready,
            ..turn
        };
        let mut batch = VecDeque::from([peer(link(4022), TCP_SYN, 62, 0, &[])]);
        for _ in 1..8 {
            batch.push_back(peer(link(4023), TCP_RST, 1, 0, &[]));
        }
        batch.push_back(peer(cfg, TCP_SYN, 65, 0, &[]));
        let mut hear = |_: Option<&[u8]>, rx: &mut [u8], how: Receive| {
            assert_eq!(how, Receive::Look);
            let frame = batch.pop_front().unwrap();
            rx[..frame.len()].copy_from_slice(&frame);
            Ok(Some(frame.len()))
        };
        assert!(
            sockets
                .listen_once(id, 10, ready, &mut hear, &mut budget)
                .unwrap()
                .is_none()
        );
        assert!(sockets.tcp.is_waiting(other));
        assert!(
            sockets
                .listen_once(id, 10, ready, hear, &mut budget)
                .unwrap()
                .is_some()
        );
        assert!(batch.is_empty());
        assert!(
            sockets
                .listen_once(
                    other,
                    10,
                    ready,
                    |_, _, _| panic!("already queued"),
                    &mut budget
                )
                .unwrap()
                .is_some()
        );
        sockets.tcp.close(other);
        let mut looks = 0;
        let mut wire = VecDeque::from([
            peer(link(4022), TCP_RST, 1, 0, &[]),
            peer(cfg, TCP_SYN, 66, 0, &[]),
        ]);
        let mut hear = |_: Option<&[u8]>, rx: &mut [u8], how: Receive| {
            assert_eq!(how, Receive::Look);
            looks += 1;
            let frame = wire.pop_front().unwrap();
            rx[..frame.len()].copy_from_slice(&frame);
            Ok(Some(frame.len()))
        };
        assert!(
            sockets
                .listen_once(id, 10, turn, &mut hear, &mut budget)
                .unwrap()
                .is_none()
        );
        let mut stream = sockets
            .listen_once(id, 10, turn, hear, &mut budget)
            .unwrap()
            .unwrap();
        assert_eq!(looks, 2);
        stream.register(sockets.tcp, &mut budget).unwrap();
        let mut copies = Vec::new();
        for now_ms in [50_000, 50_000, 50_199, 50_200] {
            assert_eq!(
                stream.run_shared(
                    StreamCall::Connect,
                    StreamTurn { now_ms, ..turn },
                    &mut sockets,
                    |tx, _, _| {
                        if let Some(tx) = tx {
                            let h = decode_tcp_eth_frame(tx)?.2;
                            assert_eq!((h.flags, h.ack), (TCP_SYN | TCP_ACK, 67));
                            copies.push(now_ms);
                        }
                        Ok(None)
                    },
                    &mut budget
                ),
                Ok(0)
            );
        }
        assert_eq!(copies, [50_000, 50_200]);
        assert_eq!(
            stream.run_shared(
                StreamCall::Connect,
                turn,
                &mut sockets,
                |_, _, _| panic!("backwards clock must not touch the card"),
                &mut budget
            ),
            Err(StreamError::Net(NetError::InvalidTcpState))
        );
    }

    #[test]
    fn fos_82bch_a_lost_end_retries_once_and_an_ack_on_the_deadline_wins() {
        let cfg = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (cfg.local_mac, cfg.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let mut stream = TcpStream::new(cfg);
        stream.register(sockets.tcp, &mut budget).unwrap();
        let mut response = None;
        stream
            .run_shared(
                StreamCall::Connect,
                free_turn(100),
                &mut sockets,
                |tx, rx, how| {
                    if let Some(tx) = tx {
                        let h = decode_tcp_eth_frame(tx)?.2;
                        if h.flags == TCP_SYN {
                            response =
                                Some(peer(cfg, TCP_SYN | TCP_ACK, 8, h.seq.wrapping_add(1), &[]));
                        }
                    }
                    if how == Receive::None {
                        return Ok(None);
                    }
                    Ok(response.take().map(|frame| {
                        rx[..frame.len()].copy_from_slice(&frame);
                        frame.len()
                    }))
                },
                &mut budget,
            )
            .unwrap();
        assert!(!stream.opening());
        let mut wire = Vec::new();
        let mut sent: Vec<(u64, u32)> = Vec::new();
        let mut replies = Vec::new();
        for now_ms in [200, 200, 399, 400, 799, 800] {
            let mut looks = 0;
            let mut ack = if now_ms == 800 {
                Some(peer(
                    cfg,
                    TCP_FIN | TCP_ACK,
                    9,
                    sent[1].1.wrapping_add(1),
                    &[],
                ))
            } else {
                None
            };
            let turn = StreamTurn {
                receive: StreamPoll::Once,
                ..free_turn(now_ms)
            };
            stream
                .run_shared(
                    StreamCall::Close,
                    turn,
                    &mut sockets,
                    |tx, rx, how| {
                        if let Some(tx) = tx {
                            let h = decode_tcp_eth_frame(tx)?.2;
                            wire.push((now_ms, h.flags, h.ack, h.window));
                            if h.flags & TCP_FIN != 0 {
                                sent.push((now_ms, h.seq));
                            } else if h.ack == 10 {
                                replies.push((now_ms, h.seq));
                            }
                        }
                        if how == Receive::None {
                            return Ok(None);
                        }
                        assert_eq!(how, Receive::Look);
                        looks += 1;
                        Ok(ack.take().map(|frame| {
                            rx[..frame.len()].copy_from_slice(&frame);
                            frame.len()
                        }))
                    },
                    &mut budget,
                )
                .unwrap();
            assert_eq!(looks, 1);
            assert_eq!(stream.unacknowledged(), now_ms < 800);
        }
        assert_eq!(sent, [(200, sent[0].1), (400, sent[0].1)]);
        assert_eq!(replies, [(800, sent[0].1.wrapping_add(1))]);
        assert!(stream.ended());
        // REL.01 dev-linux-udp, run 41c27b43. After last close there is
        // nobody to read. Never reopen the window or follow the FIN with
        // a window update that still acknowledges the old sequence.
        assert_eq!(
            wire,
            [
                (200, TCP_FIN | TCP_ACK, 9, 0),
                (400, TCP_FIN | TCP_ACK, 9, 0),
                (800, TCP_ACK, 10, 0),
            ]
        );
    }

    #[test]
    fn fos_rhdgw_two_replies_arrive_in_the_other_turn() {
        // Exactly the same two turns without a sorter lose port 4022's
        // only SYN-ACK. The peer never sends it or any data a second time.
        for shared in [false, true] {
            let (a, b) = (link(4021), link(4022));
            let (mut left, mut right) = (TcpStream::new(a), TcpStream::new(b));
            let mut budget = AllocBudget::unlimited();
            let mut sockets = SocketRx {
                own: (a.local_mac, a.local_ip),
                tcp: &mut TcpTable::default(),
                datagrams: &mut DatagramTable::new(),
            };
            if shared {
                left.register(sockets.tcp, &mut budget).unwrap();
                right.register(sockets.tcp, &mut budget).unwrap();
            }
            let (left_ack, right_ack) = (start(&mut left), start(&mut right));
            let mut wire = VecDeque::from([
                peer(b, TCP_SYN | TCP_ACK, 700, right_ack, &[]),
                peer(a, TCP_SYN | TCP_ACK, 200, left_ack, &[]),
            ]);
            for call in [StreamCall::Connect, StreamCall::Receive] {
                for stream in [&mut left, &mut right] {
                    let port = stream.link().local_port;
                    let lost = !shared && port == b.local_port;
                    let mut repeated_syn = 0;
                    let mut card = |tx: Option<&[u8]>, rx: &mut [u8], how: Receive| {
                        if let Some(tx) = tx {
                            let (_, _, h, _) = decode_tcp_eth_frame(tx)?;
                            assert_eq!(h.src_port, port);
                            if lost {
                                // Its only SYN-ACK went to the other caller.
                                // At 200 ms the original SYN is due again.
                                assert_eq!(h.flags, TCP_SYN);
                                assert_eq!(h.seq.wrapping_add(1), right_ack);
                                repeated_syn += 1;
                            } else {
                                assert_eq!(h.flags, TCP_ACK);
                                assert!(match port {
                                    4021 => matches!(h.ack, 201 | 206),
                                    4022 => matches!(h.ack, 701 | 707),
                                    _ => false,
                                });
                            }
                        }
                        if how == Receive::None {
                            return Ok(None);
                        }
                        Ok(wire.pop_front().map(|bytes| {
                            rx[..bytes.len()].copy_from_slice(&bytes);
                            bytes.len()
                        }))
                    };
                    let done = if shared {
                        stream.run_shared(call, free_turn(100), &mut sockets, card, &mut budget)
                    } else {
                        stream.run(
                            call,
                            4,
                            |tx, rx, _| card(tx, rx, Receive::Look),
                            &mut budget,
                        )
                    };
                    assert_eq!(repeated_syn, i32::from(lost));
                    if lost {
                        assert_eq!(done, Err(StreamError::TimedOut));
                        assert!(stream.opening());
                    } else {
                        assert_eq!(done, Ok(0), "port {}", stream.link().local_port);
                    }
                }
                assert!(wire.is_empty());
                if !shared {
                    break;
                }
                if call == StreamCall::Connect {
                    wire.push_back(peer(b, TCP_ACK, 701, right_ack, b"second"));
                    wire.push_back(peer(a, TCP_ACK, 201, left_ack, b"first"));
                }
            }
            if shared {
                assert_eq!(left.ready(), b"first");
                assert_eq!(right.ready(), b"second");
            }
        }
    }

    #[test]
    fn fos_rhdgw_a_waiting_connection_keeps_a_caller_and_a_datagram() {
        let a = link(4021);
        let b = L2LinkConfig {
            remote_port: 8081,
            ..a
        };
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (a.local_mac, a.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let local = (a.local_ip, a.local_port);
        let listener = sockets.tcp.listen(local, &mut budget).unwrap();
        assert!(sockets.tcp.is_taken(a.local_port));
        assert!(!sockets.tcp.is_taken(a.local_port + 1));
        let udp = sockets.datagrams.open().unwrap();
        sockets.datagrams.bind(udp, local, || 0).unwrap();
        let mut stream = TcpStream::new(a);
        stream.register(sockets.tcp, &mut budget).unwrap();
        let ack = start(&mut stream);
        let mut datagram = alloc::vec![0; MAX_ETH_FRAME_BYTES];
        let n = encode_udp_eth_frame(
            a.gateway_mac,
            a.local_mac,
            a.remote_ip,
            a.local_ip,
            42,
            a.remote_port,
            a.local_port,
            b"only UDP",
            &mut datagram,
            &mut budget,
        )
        .unwrap();
        datagram.truncate(n);
        let mut wire = VecDeque::from([
            peer(b, TCP_SYN, 900, 0, &[]),
            peer(a, TCP_SYN | TCP_ACK, 200, ack, &[]),
            datagram, // arrives while the window closes
        ]);
        let mut emitted = Vec::new();
        let done = stream.run_shared(
            StreamCall::Connect,
            free_turn(100),
            &mut sockets,
            |tx, rx, how| {
                if let Some(tx) = tx {
                    emitted.push(decode_tcp_eth_frame(tx)?.2);
                }
                if how == Receive::None {
                    return Ok(None);
                }
                Ok(wire.pop_front().map(|bytes| {
                    rx[..bytes.len()].copy_from_slice(&bytes);
                    bytes.len()
                }))
            },
            &mut budget,
        );
        assert_eq!(done, Ok(0));
        assert!(wire.is_empty());
        assert!(!emitted.is_empty());
        assert!(sockets.tcp.is_waiting(listener));
        assert_eq!(sockets.datagrams.arrivals(udp), Ok(1));
        assert!(
            emitted
                .iter()
                .all(|h| h.dst_port == a.remote_port && h.flags == TCP_ACK)
        );
        let caller = sockets
            .listen_once(
                listener,
                101,
                free_turn(100),
                |_, _, _| panic!("caller already queued"),
                &mut budget,
            )
            .unwrap()
            .unwrap();
        assert!(caller.opening());
        assert_eq!(caller.link().remote_port, b.remote_port);
        assert_eq!(
            sockets.datagrams.take(udp).unwrap().unwrap().payload,
            b"only UDP"
        );
        assert_eq!(sockets.datagrams.take(udp), Ok(None));
        assert!(!sockets.tcp.is_waiting(listener));
        assert_eq!(sockets.datagrams.arrivals(udp), Ok(1));
    }

    #[test]
    fn fos_rhdgw_a_full_socket_cannot_displace_another_or_survive_close() {
        let a = link(4021);
        let b = L2LinkConfig {
            remote_ip: [10, 0, 2, 3],
            ..a
        };
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (a.local_mac, a.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        let (mut first, mut second) = (TcpStream::new(a), TcpStream::new(b));
        assert_eq!(
            first.register(sockets.tcp, &mut AllocBudget::fail_on(1)),
            Err(NetError::OutOfMemory)
        );
        assert!(sockets.tcp.is_empty());
        first.register(sockets.tcp, &mut budget).unwrap();
        second.register(sockets.tcp, &mut budget).unwrap();
        let (old, other) = (first.inbox.unwrap(), second.inbox.unwrap());
        assert_eq!(
            TcpStream::new(a).register(sockets.tcp, &mut budget),
            Err(NetError::InvalidTcpState)
        );
        for nth in 1..=2 {
            let frame = peer(a, TCP_ACK, 20, 7, b"lost");
            assert_eq!(
                sockets.deliver(&frame, None, &mut AllocBudget::fail_on(nth)),
                Routed::Taken
            );
            assert!(sockets.tcp.receiver(old).unwrap().waiting.is_empty());
        }
        for i in 0..6 {
            let frame = peer(a, TCP_ACK, i, 7, &[i as u8]);
            assert_eq!(sockets.deliver(&frame, None, &mut budget), Routed::Taken);
        }
        assert_eq!(
            sockets.deliver(&peer(b, TCP_ACK, 44, 8, b"kept"), None, &mut budget),
            Routed::Taken
        );
        let backlog = &sockets.tcp.receiver(old).unwrap().waiting;
        assert_eq!(
            backlog.iter().map(|p| p.payload[0]).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        first.unregister(sockets.tcp);
        assert!(sockets.tcp.receiver(old).is_err());
        assert!(sockets.tcp.is_taken(a.local_port));
        let mut replacement = TcpStream::new(a);
        replacement.register(sockets.tcp, &mut budget).unwrap();
        sockets.tcp.close(old);
        assert!(
            sockets
                .tcp
                .receiver(replacement.inbox.unwrap())
                .unwrap()
                .waiting
                .is_empty()
        );
        assert_eq!(
            sockets
                .tcp
                .receiver(other)
                .unwrap()
                .waiting
                .pop_front()
                .unwrap()
                .payload,
            b"kept"
        );
        second.unregister(sockets.tcp);
        replacement.unregister(sockets.tcp);
        assert!(!sockets.tcp.is_taken(a.local_port));
        assert!(sockets.tcp.is_empty());
    }

    #[test]
    fn fos_rhdgw_closed_and_listening_ports_answer_only_valid_requests() {
        let a = link(4021);
        let mut budget = AllocBudget::unlimited();
        let mut sockets = SocketRx {
            own: (a.local_mac, a.local_ip),
            tcp: &mut TcpTable::default(),
            datagrams: &mut DatagramTable::new(),
        };
        for (flags, expected) in [
            (TCP_ACK, (TCP_RST, 556, 0)),
            (TCP_SYN, (TCP_RST | TCP_ACK, 0, 2)),
            (TCP_FIN, (TCP_RST | TCP_ACK, 0, 2)),
            (TCP_SYN | TCP_FIN, (TCP_RST | TCP_ACK, 0, 3)),
            (0, (TCP_RST | TCP_ACK, 0, 1)),
        ] {
            let seg = peer(a, flags, u32::MAX - 1, 556, b"hey");
            let Routed::Reset(reply) = sockets.deliver(&seg, None, &mut budget) else {
                panic!("unanswered closed port");
            };
            let (eth, ip, h, bytes) = decode_tcp_eth_frame(&reply).unwrap();
            assert_eq!((eth.src, eth.dst), (a.local_mac, a.gateway_mac));
            assert_eq!((ip.src, ip.dst), (a.local_ip, a.remote_ip));
            assert_eq!((h.src_port, h.dst_port), (a.local_port, a.remote_port));
            assert_eq!((h.flags, h.seq, h.ack), expected);
            assert!(bytes.is_empty());
        }
        let request = peer(a, TCP_SYN, 8, 0, &[]);
        assert_eq!(
            sockets.deliver(&request, Some(&a), &mut budget),
            Routed::Elsewhere
        );
        let mut bad_checksum = request.clone();
        bad_checksum[45] ^= 1;
        let mut fragment = request.clone();
        fragment[20] = 0x20;
        fragment[24..26].fill(0);
        let checksum = internet_checksum(&fragment[14..34]);
        fragment[24..26].copy_from_slice(&checksum.to_be_bytes());
        for invalid in [
            peer(a, TCP_RST, 8, 0, &[]),
            peer(a, TCP_RST | TCP_ACK, 8, 7, &[]),
            peer(
                L2LinkConfig {
                    remote_ip: [127, 0, 0, 1],
                    ..a
                },
                TCP_SYN,
                8,
                0,
                &[],
            ),
            peer(
                L2LinkConfig {
                    local_mac: [0xff; 6],
                    ..a
                },
                TCP_SYN,
                8,
                0,
                &[],
            ),
            peer(
                L2LinkConfig {
                    local_ip: [10, 0, 2, 16],
                    ..a
                },
                TCP_SYN,
                8,
                0,
                &[],
            ),
            peer(
                L2LinkConfig {
                    gateway_mac: [0xff; 6],
                    ..a
                },
                TCP_SYN,
                8,
                0,
                &[],
            ),
            bad_checksum,
            fragment,
            request[..50].to_vec(),
        ] {
            assert!(!matches!(
                sockets.deliver(&invalid, None, &mut budget),
                Routed::Reset(_)
            ));
        }
        let id = sockets
            .tcp
            .listen((a.local_ip, a.local_port), &mut budget)
            .unwrap();
        let mut incoming = VecDeque::from([
            peer(a, TCP_RST | TCP_ACK, 8, 7, &[]),
            peer(a, TCP_ACK, 8, 7, &[]),
            request,
        ]);
        let mut replies = Vec::new();
        let caller = sockets
            .listen_once(
                id,
                1,
                free_turn(100),
                |tx, rx, how| {
                    if let Some(tx) = tx {
                        assert_eq!(how, Receive::None);
                        replies.push(decode_tcp_eth_frame(tx)?.2);
                        return Ok(None);
                    }
                    Ok(incoming.pop_front().map(|bytes| {
                        rx[..bytes.len()].copy_from_slice(&bytes);
                        bytes.len()
                    }))
                },
                &mut budget,
            )
            .unwrap();
        assert!(caller.is_some());
        assert_eq!(replies.len(), 1);
        assert_eq!((replies[0].flags, replies[0].seq), (TCP_RST, 7));
    }
}
