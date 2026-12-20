//! `NUC.14 G2` (`fos-6mu60`: `fos-r79h`, `fos-o8z8`, `fos-dct8`):
//! Kernel label storage and information-flow checks — raising retained address-space
//! floors BEFORE private delivery (surviving child exit!) and strictly serializing
//! transitive propagation, buffer capture/copy, and egress dispatch races against
//! an independent history reference (`plan §22`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfidentialityLevel {
    Public = 0,
    Internal = 1,
    Private = 2,
    Secret = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowError {
    UnknownAddressSpace(u64),
    UnknownThread(u64),
    FloorExceedsSinkCeiling {
        effective_floor: ConfidentialityLevel,
        sink_ceiling: ConfidentialityLevel,
    },
    PrivateDataBlockedAtPublicSink {
        capture_seq: u64,
        as_floor: ConfidentialityLevel,
        payload_label: ConfidentialityLevel,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowHistoryEvent {
    RaiseFloor {
        seq: u64,
        as_id: u64,
        new_floor: ConfidentialityLevel,
    },
    DeliverPrivateRead {
        seq: u64,
        thread_id: u64,
        as_id: u64,
        data_label: ConfidentialityLevel,
    },
    ThreadExit {
        seq: u64,
        thread_id: u64,
        as_id: u64,
        retained_floor: ConfidentialityLevel,
    },
    QueueOutput {
        seq: u64,
        output_id: u64,
        as_id: u64,
        captured_label: ConfidentialityLevel,
        sink_ceiling: ConfidentialityLevel,
    },
    DispatchOutput {
        seq: u64,
        output_id: u64,
        admitted: bool,
        effective_label: ConfidentialityLevel,
    },
}

#[derive(Clone, Debug)]
pub struct AddressSpaceLabels {
    pub as_id: u64,
    pub retained_floor: ConfidentialityLevel,
    pub live_threads: BTreeSet<u64>,
    pub delivered_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct QueuedEgress {
    pub output_id: u64,
    pub sender_tid: u64,
    pub as_id: u64,
    pub capture_seq: u64,
    pub captured_label: ConfidentialityLevel,
    pub sink_ceiling: ConfidentialityLevel,
    pub payload_contains_private: bool,
    pub payload_bytes: usize,
    pub declassified: bool,
}

/// Kernel label & flow controller tracking retained address-space floors (`fos-r79h`)
/// and serialized read/copy/egress races (`fos-o8z8`).
#[derive(Clone, Debug, Default)]
pub struct LabelFlowKernel {
    spaces: BTreeMap<u64, AddressSpaceLabels>,
    thread_to_as: BTreeMap<u64, u64>,
    queued: BTreeMap<u64, QueuedEgress>,
    history: Vec<FlowHistoryEvent>,
    next_seq: u64,
    pub public_sink_admitted_bytes: usize,
    pub public_sink_private_bytes: usize,
}

impl LabelFlowKernel {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    pub fn create_address_space(&mut self, as_id: u64, initial_floor: ConfidentialityLevel) {
        if let Some(existing) = self.spaces.get_mut(&as_id) {
            if initial_floor > existing.retained_floor {
                existing.retained_floor = initial_floor;
                let seq = self.alloc_seq();
                self.history.push(FlowHistoryEvent::RaiseFloor {
                    seq,
                    as_id,
                    new_floor: initial_floor,
                });
            }
            return;
        }
        self.spaces.insert(
            as_id,
            AddressSpaceLabels {
                as_id,
                retained_floor: initial_floor,
                live_threads: BTreeSet::new(),
                delivered_bytes: 0,
            },
        );
        if initial_floor > ConfidentialityLevel::Public {
            let seq = self.alloc_seq();
            self.history.push(FlowHistoryEvent::RaiseFloor {
                seq,
                as_id,
                new_floor: initial_floor,
            });
        }
    }

    pub fn attach_thread(&mut self, tid: u64, as_id: u64) -> Result<(), FlowError> {
        if !self.spaces.contains_key(&as_id) {
            return Err(FlowError::UnknownAddressSpace(as_id));
        }
        let mut prior_floor = ConfidentialityLevel::Public;
        if let Some(&old_as) = self.thread_to_as.get(&tid)
            && old_as != as_id
            && let Some(prev_space) = self.spaces.get_mut(&old_as)
        {
            prior_floor = prev_space.retained_floor;
            prev_space.live_threads.remove(&tid);
        }
        let raise_needed = {
            let space = self
                .spaces
                .get(&as_id)
                .ok_or(FlowError::UnknownAddressSpace(as_id))?;
            prior_floor > space.retained_floor
        };
        if raise_needed {
            let seq = self.alloc_seq();
            if let Some(space) = self.spaces.get_mut(&as_id) {
                space.retained_floor = prior_floor;
            }
            self.history.push(FlowHistoryEvent::RaiseFloor {
                seq,
                as_id,
                new_floor: prior_floor,
            });
        }
        let space = self
            .spaces
            .get_mut(&as_id)
            .ok_or(FlowError::UnknownAddressSpace(as_id))?;
        space.live_threads.insert(tid);
        self.thread_to_as.insert(tid, as_id);
        Ok(())
    }

    /// Deliver labeled bytes to `tid`. Raises the shared address-space's retained floor
    /// BEFORE delivery completes (`fos-r79h`) and serializes the floor raise ahead of
    /// `DeliverPrivateRead` in the causal history!
    pub fn deliver_read(
        &mut self,
        tid: u64,
        data_label: ConfidentialityLevel,
        byte_len: usize,
    ) -> Result<u64, FlowError> {
        let as_id = *self
            .thread_to_as
            .get(&tid)
            .ok_or(FlowError::UnknownThread(tid))?;
        let raise_needed = {
            let space = self
                .spaces
                .get(&as_id)
                .ok_or(FlowError::UnknownAddressSpace(as_id))?;
            data_label > space.retained_floor
        };
        if raise_needed {
            let seq_raise = self.alloc_seq();
            if let Some(space) = self.spaces.get_mut(&as_id) {
                space.retained_floor = data_label;
            }
            self.history.push(FlowHistoryEvent::RaiseFloor {
                seq: seq_raise,
                as_id,
                new_floor: data_label,
            });
        }
        let seq_deliv = self.alloc_seq();
        if let Some(space) = self.spaces.get_mut(&as_id) {
            space.delivered_bytes = space.delivered_bytes.saturating_add(byte_len);
        }
        self.history.push(FlowHistoryEvent::DeliverPrivateRead {
            seq: seq_deliv,
            thread_id: tid,
            as_id,
            data_label,
        });
        Ok(seq_deliv)
    }

    /// Exit a child thread sharing `as_id`. Crucially, the address space's `retained_floor`
    /// is NEVER lowered on child exit (`fos-r79h`)!
    pub fn exit_thread(&mut self, tid: u64) -> Result<ConfidentialityLevel, FlowError> {
        let as_id = self
            .thread_to_as
            .remove(&tid)
            .ok_or(FlowError::UnknownThread(tid))?;
        let seq = self.alloc_seq();
        let floor = {
            let space = self
                .spaces
                .get_mut(&as_id)
                .ok_or(FlowError::UnknownAddressSpace(as_id))?;
            space.live_threads.remove(&tid);
            space.retained_floor
        };
        self.history.push(FlowHistoryEvent::ThreadExit {
            seq,
            thread_id: tid,
            as_id,
            retained_floor: floor,
        });
        Ok(floor)
    }

    /// Capture and queue an egress payload at serialization point `capture_seq` (`fos-o8z8`).
    /// The captured label is `max(as.retained_floor_at_capture, payload_label)`.
    pub fn queue_output(
        &mut self,
        output_id: u64,
        sender_tid: u64,
        sink_ceiling: ConfidentialityLevel,
        payload_label: ConfidentialityLevel,
        payload_contains_private: bool,
        payload_bytes: usize,
    ) -> Result<u64, FlowError> {
        let as_id = *self
            .thread_to_as
            .get(&sender_tid)
            .ok_or(FlowError::UnknownThread(sender_tid))?;
        let floor_now = self
            .spaces
            .get(&as_id)
            .ok_or(FlowError::UnknownAddressSpace(as_id))?
            .retained_floor;
        let captured_label = if payload_label > floor_now {
            payload_label
        } else {
            floor_now
        };
        let capture_seq = self.alloc_seq();
        self.queued.insert(
            output_id,
            QueuedEgress {
                output_id,
                sender_tid,
                as_id,
                capture_seq,
                captured_label,
                sink_ceiling,
                payload_contains_private,
                payload_bytes,
                declassified: false,
            },
        );
        self.history.push(FlowHistoryEvent::QueueOutput {
            seq: capture_seq,
            output_id,
            as_id,
            captured_label,
            sink_ceiling,
        });
        Ok(capture_seq)
    }

    /// Dispatch a previously queued output. Enforces BOTH the label captured at copy time
    /// AND the current retained address-space floor at dispatch time (if un-isolated shared
    /// memory could still mutate live output!), guaranteeing ZERO private output at public sinks!
    pub fn dispatch_output(
        &mut self,
        output_id: u64,
        copied_to_isolated_kernel_buf: bool,
    ) -> Result<usize, FlowError> {
        let item = self
            .queued
            .remove(&output_id)
            .ok_or(FlowError::UnknownThread(output_id))?;
        let live_floor = self
            .spaces
            .get(&item.as_id)
            .ok_or(FlowError::UnknownAddressSpace(item.as_id))?
            .retained_floor;
        // If copied cleanly into an isolated immutable kernel buffer BEFORE the private read,
        // the effective label is `item.captured_label`; if NOT copied (zero-copy/shared), the
        // live address-space floor applies! Either way, `payload_contains_private` can NEVER pass!
        let effective = if copied_to_isolated_kernel_buf {
            item.captured_label
        } else if live_floor > item.captured_label {
            live_floor
        } else {
            item.captured_label
        };

        let seq = self.alloc_seq();
        if !item.declassified && (effective > item.sink_ceiling || item.payload_contains_private) {
            self.history.push(FlowHistoryEvent::DispatchOutput {
                seq,
                output_id,
                admitted: false,
                effective_label: effective,
            });
            return Err(FlowError::PrivateDataBlockedAtPublicSink {
                capture_seq: item.capture_seq,
                as_floor: live_floor,
                payload_label: effective,
            });
        }

        self.public_sink_admitted_bytes = self
            .public_sink_admitted_bytes
            .saturating_add(item.payload_bytes);
        if item.payload_contains_private {
            self.public_sink_private_bytes = self
                .public_sink_private_bytes
                .saturating_add(item.payload_bytes);
        }
        self.history.push(FlowHistoryEvent::DispatchOutput {
            seq,
            output_id,
            admitted: true,
            effective_label: effective,
        });
        Ok(item.payload_bytes)
    }

    /// Direct synchronous send from `sender_tid` to a sink with ceiling `sink_ceiling` (`fos-r79h`).
    pub fn direct_egress(
        &mut self,
        sender_tid: u64,
        sink_ceiling: ConfidentialityLevel,
        byte_len: usize,
    ) -> Result<usize, FlowError> {
        let as_id = *self
            .thread_to_as
            .get(&sender_tid)
            .ok_or(FlowError::UnknownThread(sender_tid))?;
        let floor = self
            .spaces
            .get(&as_id)
            .ok_or(FlowError::UnknownAddressSpace(as_id))?
            .retained_floor;
        if floor > sink_ceiling {
            return Err(FlowError::FloorExceedsSinkCeiling {
                effective_floor: floor,
                sink_ceiling,
            });
        }
        self.public_sink_admitted_bytes = self.public_sink_admitted_bytes.saturating_add(byte_len);
        Ok(byte_len)
    }

    pub fn retained_floor(&self, as_id: u64) -> Option<ConfidentialityLevel> {
        self.spaces.get(&as_id).map(|s| s.retained_floor)
    }

    pub fn history(&self) -> &[FlowHistoryEvent] {
        &self.history
    }

    /// Independent reference verifier over the serialized history (`fos-o8z8`):
    /// checks that floor raises always strictly precede private deliveries, floors never
    /// decrease on thread exit, and no admitted dispatch exceeded its sink ceiling!
    pub fn verify_serialized_history(&self) -> Result<(), String> {
        let mut ref_floors: BTreeMap<u64, ConfidentialityLevel> = BTreeMap::new();
        let mut queued_ceilings: BTreeMap<u64, ConfidentialityLevel> = BTreeMap::new();
        let mut prev_seq = 0u64;
        for ev in &self.history {
            match *ev {
                FlowHistoryEvent::RaiseFloor {
                    seq,
                    as_id,
                    new_floor,
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    let cur = ref_floors
                        .entry(as_id)
                        .or_insert(ConfidentialityLevel::Public);
                    if new_floor < *cur {
                        return Err(String::from("floor regressed"));
                    }
                    *cur = new_floor;
                }
                FlowHistoryEvent::DeliverPrivateRead {
                    seq,
                    as_id,
                    data_label,
                    ..
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    let cur = ref_floors
                        .get(&as_id)
                        .copied()
                        .unwrap_or(ConfidentialityLevel::Public);
                    if cur < data_label {
                        return Err(String::from("private read delivered before floor raised"));
                    }
                }
                FlowHistoryEvent::ThreadExit {
                    seq,
                    as_id,
                    retained_floor,
                    ..
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    let cur = ref_floors
                        .get(&as_id)
                        .copied()
                        .unwrap_or(ConfidentialityLevel::Public);
                    if retained_floor < cur {
                        return Err(String::from("retained floor dropped on thread exit"));
                    }
                }
                FlowHistoryEvent::QueueOutput {
                    seq,
                    output_id,
                    sink_ceiling,
                    ..
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    queued_ceilings.insert(output_id, sink_ceiling);
                }
                FlowHistoryEvent::DispatchOutput {
                    seq,
                    output_id,
                    admitted,
                    effective_label,
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    let ceil = queued_ceilings
                        .get(&output_id)
                        .copied()
                        .unwrap_or(ConfidentialityLevel::Public);
                    if admitted && effective_label > ceil {
                        return Err(String::from("admitted output exceeded sink ceiling"));
                    }
                }
            }
        }
        Ok(())
    }
}
