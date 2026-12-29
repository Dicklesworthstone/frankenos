//! `NET.02 G1` (`fos-s63p2`: `fos-cx6p`, `fos-737q`, `fos-f25y`, `fos-4zuy`,
//! `fos-q4e0`, `fos-qq65`):
//! Per-Core `netd` Shards — Keyed RSS Ownership, Durable Control Generations,
//! Sequenced Poll-to-Interrupt Arming, SNAT Port Spillover, Isolated Shard Restart,
//! and Persistent `TIME-WAIT` Exclusion (`§13.3–§13.6`, `DEC-14`, `FOS-INV-04`,
//! `FOS-INV-09`, `FOS-INV-14`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::bootfs::blake3_hash;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetdError {
    OutOfMemory,
    InvalidShard,
    ShardStopped,
    StaleControlGeneration,
    SnatPortsExhausted,
    NoMatchingBinding,
    TimeWaitExcluded { expires_ms: u64 },
    StreamNotFound,
    StreamReset,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowTuple {
    pub proto: u8,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmOutcome {
    Armed,
    /// A completion arrived between the final empty poll and interrupt arming (`fos-737q`)!
    RecheckRequired { pending_seq: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxCompletion {
    pub seq: u64,
    pub slot_id: u64,
    pub shard_id: usize,
    pub delivered_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardStream {
    pub stream_id: u64,
    pub shard_id: usize,
    pub shard_control_gen: u64,
    pub tuple: FlowTuple,
    pub reset: bool,
    pub bytes_len: usize,
    pub bytes: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistentListener {
    pub listener_id: u64,
    pub shard_id: usize,
    pub is_udp: bool,
    pub port: u16,
    pub active_gen: u64,
    pub recreate_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnatBinding {
    pub binding_id: u64,
    pub origin_shard: usize,
    pub owner_shard: usize,
    pub nat_port: u16,
    pub tuple: FlowTuple,
    pub reply_deliveries: u32,
    pub icmp_deliveries: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TimeWaitRecord {
    tuple: FlowTuple,
    expires_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardState {
    pub shard_id: usize,
    pub control_gen: u64,
    pub alive: bool,
    pub rx_seq: u64,
    pub interrupt_armed: bool,
    pub port_start: u16,
    pub port_end: u16,
    pub next_port: u16,
}

/// `NET.02 G1` Per-Core `netd` Shard Cluster (`FOS-INV-04`, `FOS-INV-09`, `FOS-INV-14`).
pub struct NetdCluster {
    rss_key: [u8; 16],
    steering_enabled: bool,
    shards: FallibleVec<ShardState>,
    rx_completions: FallibleVec<RxCompletion>,
    streams: FallibleVec<ShardStream>,
    listeners: FallibleVec<PersistentListener>,
    snat_bindings: FallibleVec<SnatBinding>,
    time_wait: FallibleVec<TimeWaitRecord>,
    next_stream_id: u64,
    next_listener_id: u64,
    next_binding_id: u64,
}

impl NetdCluster {
    pub fn try_new(
        rss_key: [u8; 16],
        shard_count: usize,
        ports_per_shard: u16,
        budget: &mut AllocBudget,
    ) -> Result<Self, NetdError> {
        if shard_count == 0 || ports_per_shard == 0 {
            return Err(NetdError::InvalidShard);
        }
        let mut shards = FallibleVec::try_with_capacity(shard_count, budget)
            .map_err(|_| NetdError::OutOfMemory)?;
        let base_port = 40_000u16;
        for sid in 0..shard_count {
            let sid_u16 = u16::try_from(sid).map_err(|_| NetdError::InvalidShard)?;
            let offset = sid_u16
                .checked_mul(ports_per_shard)
                .ok_or(NetdError::InvalidShard)?;
            let p_start = base_port
                .checked_add(offset)
                .ok_or(NetdError::InvalidShard)?;
            let p_end = p_start
                .checked_add(ports_per_shard)
                .ok_or(NetdError::InvalidShard)?;
            shards
                .try_push(
                    ShardState {
                        shard_id: sid,
                        control_gen: 1,
                        alive: true,
                        rx_seq: 0,
                        interrupt_armed: false,
                        port_start: p_start,
                        port_end: p_end,
                        next_port: p_start,
                    },
                    budget,
                )
                .map_err(|_| NetdError::OutOfMemory)?;
        }
        Ok(Self {
            rss_key,
            steering_enabled: false,
            shards,
            rx_completions: FallibleVec::new(),
            streams: FallibleVec::new(),
            listeners: FallibleVec::new(),
            snat_bindings: FallibleVec::new(),
            time_wait: FallibleVec::new(),
            next_stream_id: 1,
            next_listener_id: 1,
            next_binding_id: 1,
        })
    }

    pub fn set_steering_enabled(&mut self, enabled: bool) {
        self.steering_enabled = enabled;
    }

    pub fn shard(&self, shard_id: usize) -> Result<ShardState, NetdError> {
        self.shards
            .as_slice()
            .get(shard_id)
            .copied()
            .ok_or(NetdError::InvalidShard)
    }

    /// `fos-cx6p`: Keyed flow-to-shard ownership hash — identical whether hardware steering is
    /// disabled (software dispatch) or enabled (NIC steering) under one `rss_key`!
    pub fn assign_flow_owner(&self, tuple: FlowTuple) -> usize {
        let mut buf = [0u8; 32];
        buf[0..16].copy_from_slice(&self.rss_key);
        buf[16] = tuple.proto;
        buf[17..21].copy_from_slice(&tuple.local_ip);
        buf[21..23].copy_from_slice(&tuple.local_port.to_le_bytes());
        buf[23..27].copy_from_slice(&tuple.remote_ip);
        buf[27..29].copy_from_slice(&tuple.remote_port.to_le_bytes());
        // Steering flag intentionally does NOT alter canonical hash ownership (`fos-cx6p`)!
        let h = blake3_hash(&buf[..29]);
        let val = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        (val as usize) % self.shards.len()
    }

    /// `fos-737q`: Poll all undelivered completions on `shard_id`, returning `(observed_seq, delivered_count)`.
    pub fn poll_shard_rx(&mut self, shard_id: usize) -> Result<(u64, usize), NetdError> {
        let s = self.shard(shard_id)?;
        if !s.alive {
            return Err(NetdError::ShardStopped);
        }
        let mut delivered = 0usize;
        for i in 0..self.rx_completions.len() {
            let c = self.rx_completions.as_slice()[i];
            if c.shard_id == shard_id && c.delivered_count == 0 {
                if let Some(cm) = self.rx_completions.get_mut(i) {
                    cm.delivered_count = 1;
                }
                delivered += 1;
            }
        }
        Ok((s.rx_seq, delivered))
    }

    /// `fos-737q`: Inject a completion arrival on `shard_id` (advancing `rx_seq` monotonically!).
    pub fn inject_rx_completion(
        &mut self,
        shard_id: usize,
        slot_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, NetdError> {
        let s = self.shard(shard_id)?;
        if !s.alive {
            return Err(NetdError::ShardStopped);
        }
        let next_seq = s.rx_seq + 1;
        self.rx_completions
            .try_push(
                RxCompletion {
                    seq: next_seq,
                    slot_id,
                    shard_id,
                    delivered_count: 0,
                },
                budget,
            )
            .map_err(|_| NetdError::OutOfMemory)?;
        if let Some(sm) = self.shards.get_mut(shard_id) {
            sm.rx_seq = next_seq;
            sm.interrupt_armed = false;
        }
        Ok(next_seq)
    }

    /// `fos-737q`: Sequenced interrupt arming — compares live `shard.rx_seq` against `observed_seq`
    /// from the final empty poll! If a completion arrived in the window, returns `RecheckRequired`
    /// instead of sleeping on a lost interrupt!
    pub fn arm_shard_interrupt(
        &mut self,
        shard_id: usize,
        observed_seq: u64,
    ) -> Result<ArmOutcome, NetdError> {
        let s = self.shard(shard_id)?;
        if !s.alive {
            return Err(NetdError::ShardStopped);
        }
        let has_undelivered = self
            .rx_completions
            .as_slice()
            .iter()
            .any(|c| c.shard_id == shard_id && c.delivered_count == 0);
        if s.rx_seq > observed_seq || has_undelivered {
            return Ok(ArmOutcome::RecheckRequired {
                pending_seq: s.rx_seq,
            });
        }
        if let Some(sm) = self.shards.get_mut(shard_id) {
            sm.interrupt_armed = true;
        }
        Ok(ArmOutcome::Armed)
    }

    /// `fos-f25y`: Allocate an outbound SNAT port starting on `origin_shard`, spilling over to
    /// another live shard when `origin_shard`'s local port range is exhausted!
    pub fn allocate_snat_binding(
        &mut self,
        origin_shard: usize,
        tuple: FlowTuple,
        budget: &mut AllocBudget,
    ) -> Result<SnatBinding, NetdError> {
        if origin_shard >= self.shards.len() {
            return Err(NetdError::InvalidShard);
        }
        let n = self.shards.len();
        let mut chosen: Option<(usize, u16)> = None;
        for step in 0..n {
            let sid = (origin_shard + step) % n;
            let s = self.shards.as_slice()[sid];
            if s.alive && s.next_port < s.port_end {
                chosen = Some((sid, s.next_port));
                break;
            }
        }
        let Some((owner_shard, nat_port)) = chosen else {
            return Err(NetdError::SnatPortsExhausted);
        };
        let bid = self.next_binding_id;
        let binding = SnatBinding {
            binding_id: bid,
            origin_shard,
            owner_shard,
            nat_port,
            tuple,
            reply_deliveries: 0,
            icmp_deliveries: 0,
        };
        self.snat_bindings
            .try_push(binding, budget)
            .map_err(|_| NetdError::OutOfMemory)?;
        if let Some(sm) = self.shards.get_mut(owner_shard) {
            sm.next_port += 1;
        }
        self.next_binding_id += 1;
        Ok(binding)
    }

    /// `fos-f25y`: Route a reply OR quoted ICMP error for `nat_port` to its exact SNAT owner shard!
    pub fn route_snat_ingress(&mut self, nat_port: u16, is_icmp_error: bool) -> Result<usize, NetdError> {
        let pos = self
            .snat_bindings
            .as_slice()
            .iter()
            .position(|b| b.nat_port == nat_port)
            .ok_or(NetdError::NoMatchingBinding)?;
        let owner = self.snat_bindings.as_slice()[pos].owner_shard;
        if let Some(bm) = self.snat_bindings.get_mut(pos) {
            if is_icmp_error {
                bm.icmp_deliveries += 1;
            } else {
                bm.reply_deliveries += 1;
            }
        }
        Ok(owner)
    }

    pub fn snat_binding(&self, binding_id: u64) -> Option<SnatBinding> {
        self.snat_bindings
            .as_slice()
            .iter()
            .find(|b| b.binding_id == binding_id)
            .copied()
    }

    /// Register a persistent listener or UDP socket on `shard_id` (recreated cleanly on shard restart!).
    pub fn register_listener(
        &mut self,
        shard_id: usize,
        presented_gen: u64,
        is_udp: bool,
        port: u16,
        budget: &mut AllocBudget,
    ) -> Result<u64, NetdError> {
        let s = self.shard(shard_id)?;
        if !s.alive {
            return Err(NetdError::ShardStopped);
        }
        if s.control_gen != presented_gen {
            return Err(NetdError::StaleControlGeneration);
        }
        let lid = self.next_listener_id;
        self.listeners
            .try_push(
                PersistentListener {
                    listener_id: lid,
                    shard_id,
                    is_udp,
                    port,
                    active_gen: s.control_gen,
                    recreate_count: 0,
                },
                budget,
            )
            .map_err(|_| NetdError::OutOfMemory)?;
        self.next_listener_id += 1;
        Ok(lid)
    }

    pub fn listener(&self, listener_id: u64) -> Option<PersistentListener> {
        self.listeners
            .as_slice()
            .iter()
            .find(|l| l.listener_id == listener_id)
            .copied()
    }

    /// `fos-4zuy` + `fos-q4e0`: Open a stream on `shard_id` verifying `control_gen` AND checking
    /// durable `TIME-WAIT` tuple exclusions!
    pub fn open_stream(
        &mut self,
        shard_id: usize,
        presented_gen: u64,
        tuple: FlowTuple,
        now_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, NetdError> {
        let s = self.shard(shard_id)?;
        if !s.alive {
            return Err(NetdError::ShardStopped);
        }
        if s.control_gen != presented_gen {
            return Err(NetdError::StaleControlGeneration);
        }
        for tw in self.time_wait.as_slice() {
            if tw.tuple == tuple && now_ms < tw.expires_ms {
                return Err(NetdError::TimeWaitExcluded {
                    expires_ms: tw.expires_ms,
                });
            }
        }
        let sid = self.next_stream_id;
        self.streams
            .try_push(
                ShardStream {
                    stream_id: sid,
                    shard_id,
                    shard_control_gen: s.control_gen,
                    tuple,
                    reset: false,
                    bytes_len: 0,
                    bytes: [0u8; 64],
                },
                budget,
            )
            .map_err(|_| NetdError::OutOfMemory)?;
        self.next_stream_id += 1;
        Ok(sid)
    }

    pub fn append_stream_bytes(&mut self, stream_id: u64, data: &[u8]) -> Result<(), NetdError> {
        let pos = self
            .streams
            .as_slice()
            .iter()
            .position(|st| st.stream_id == stream_id)
            .ok_or(NetdError::StreamNotFound)?;
        let st = self.streams.as_slice()[pos];
        if st.reset {
            return Err(NetdError::StreamReset);
        }
        let s = self.shard(st.shard_id)?;
        if !s.alive || s.control_gen != st.shard_control_gen {
            return Err(NetdError::StreamReset);
        }
        if data.len() > st.bytes.len().saturating_sub(st.bytes_len) {
            return Err(NetdError::OutOfMemory);
        }
        if let Some(sm) = self.streams.get_mut(pos) {
            sm.bytes[sm.bytes_len..sm.bytes_len + data.len()].copy_from_slice(data);
            sm.bytes_len += data.len();
        }
        Ok(())
    }

    pub fn stream(&self, stream_id: u64) -> Option<ShardStream> {
        self.streams
            .as_slice()
            .iter()
            .find(|st| st.stream_id == stream_id)
            .copied()
    }

    /// `fos-q4e0`: Record a durable `TIME-WAIT` tuple exclusion surviving shard restart!
    pub fn enter_time_wait(
        &mut self,
        tuple: FlowTuple,
        expires_ms: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), NetdError> {
        self.time_wait
            .try_push(TimeWaitRecord { tuple, expires_ms }, budget)
            .map_err(|_| NetdError::OutOfMemory)
    }

    /// `fos-4zuy` + `fos-q4e0`: Stop and restart ONLY `shard_id`:
    /// - Resets ONLY streams owned by `shard_id` (leaving healthy peer shards untouched!).
    /// - Bumps `shard.control_gen += 1` (retiring old control generations!).
    /// - Recreates persistent listeners & UDP sockets on `shard_id` under the new `control_gen`!
    /// - Preserves durable `TIME-WAIT` records intact across the restart!
    pub fn stop_and_restart_shard(&mut self, shard_id: usize) -> Result<u64, NetdError> {
        let s = self.shard(shard_id)?;
        let new_gen = s.control_gen + 1;
        // 1. Reset ONLY streams owned by `shard_id`!
        for i in 0..self.streams.len() {
            if self.streams.as_slice()[i].shard_id == shard_id
                && let Some(stm) = self.streams.get_mut(i)
            {
                stm.reset = true;
            }
        }
        // 2. Bump shard generation, reclaim shard SNAT port allocator, and bring shard back online!
        if let Some(sm) = self.shards.get_mut(shard_id) {
            sm.control_gen = new_gen;
            sm.alive = true;
            sm.interrupt_armed = false;
            sm.next_port = sm.port_start;
        }
        // 2b. Retire stale pre-restart SNAT bindings and drop undelivered RX completions for `shard_id`.
        self.snat_bindings.retain(|b| b.owner_shard != shard_id);
        self.rx_completions
            .retain(|c| !(c.shard_id == shard_id && c.delivered_count == 0));
        // 3. Recreate persistent listeners & UDP sockets owned by `shard_id`!
        for i in 0..self.listeners.len() {
            if self.listeners.as_slice()[i].shard_id == shard_id
                && let Some(lm) = self.listeners.get_mut(i)
            {
                lm.active_gen = new_gen;
                lm.recreate_count += 1;
            }
        }
        Ok(new_gen)
    }

    pub fn verify_invariants(&self) -> Result<(), NetdError> {
        for c in self.rx_completions.as_slice() {
            if c.delivered_count > 1 {
                return Err(NetdError::InvariantViolation(
                    "RX completion slot delivered more than once (fos-737q)",
                ));
            }
        }
        Ok(())
    }
}
