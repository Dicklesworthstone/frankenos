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
        if self.queued.contains_key(&output_id) {
            return Err(FlowError::PrivateDataBlockedAtPublicSink {
                capture_seq: 0,
                as_floor: floor_now,
                payload_label: captured_label,
            });
        }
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
        if !item.declassified
            && (effective > item.sink_ceiling
                || (item.payload_contains_private
                    && item.sink_ceiling < ConfidentialityLevel::Private))
        {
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
        let mut queued_meta: BTreeMap<u64, (ConfidentialityLevel, ConfidentialityLevel)> =
            BTreeMap::new();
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
                    as_id,
                    captured_label,
                    sink_ceiling,
                } => {
                    if seq <= prev_seq {
                        return Err(String::from("non-monotonic history seq"));
                    }
                    prev_seq = seq;
                    let cur = ref_floors
                        .get(&as_id)
                        .copied()
                        .unwrap_or(ConfidentialityLevel::Public);
                    if captured_label < cur {
                        return Err(String::from(
                            "queued output captured label below address-space floor",
                        ));
                    }
                    queued_meta.insert(output_id, (sink_ceiling, captured_label));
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
                    let Some((ceil, cap_label)) = queued_meta.remove(&output_id) else {
                        return Err(String::from("dispatched unknown or duplicate output_id"));
                    };
                    if effective_label < cap_label {
                        return Err(String::from(
                            "dispatched output regressed below captured label",
                        ));
                    }
                    if admitted && effective_label > ceil {
                        return Err(String::from("admitted output exceeded sink ceiling"));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod batch5_audit_tests {
    use super::*;
    use crate::egress_broker::{
        EgressBroker, EgressError, EgressGrant, HttpEgressRequest, OriginalDestMetadata,
    };
    use crate::evidence::{AuditKind, EvidenceRuntime};
    use crate::mcp_gateway::{
        GatewayError, McpCallRequest, McpGateway, McpResponse, ProtocolErrorCode, ToolDef, ToolTier,
    };
    use crate::net_proto::{
        L2LinkConfig, StreamCall, StreamError, TCP_ACK, TCP_RST, TCP_SYN, TcpHeader, TcpStream,
        decode_tcp_eth_frame, encode_tcp_eth_frame,
    };
    use crate::proc_sys_dev::{ProcError, ProcNodeKind, SyntheticProcFs};
    use alloc::string::String;
    use fos_frame_sync::AllocBudget;

    #[test]
    fn egress_broker_rejects_crlf_and_whitespace_request_smuggling() {
        let mut broker = EgressBroker::new();
        broker.register_zone(1, 1);
        broker.register_backend_name([93, 184, 216, 34], "api.example.com");
        broker.install_grant(EgressGrant {
            zone_id: 1,
            allowed_name: String::from("api.example.com"),
            allowed_port: 443,
            allow_protocol_upgrade: false,
            inject_credential_label: Some(String::from("tok")),
            budget_remaining_units: 100,
        });
        let meta = OriginalDestMetadata {
            zone_id: 1,
            zone_generation: 1,
            synthetic_ip: [100, 64, 0, 1],
            orig_dst_ip: [93, 184, 216, 34],
            orig_dst_port: 443,
            bound_name: String::from("api.example.com"),
        };
        let smuggled = HttpEgressRequest {
            operation_key: String::from("op-1"),
            sni_host: String::from("api.example.com"),
            http_authority: String::from("api.example.com"),
            method: String::from("GET"),
            path: String::from("/ok\r\nHost: evil.example.com"),
            body_digest: 1,
            requested_upgrade: None,
            stream_cost_units: 1,
        };
        assert!(matches!(
            broker.dispatch_http(&meta, &smuggled, 0),
            Err(EgressError::SniAuthorityMismatch { .. })
        ));
    }

    #[test]
    fn proc_sys_dev_fd_reuse_does_not_hijack_existing_magic_link_handle() {
        let mut procfs = SyntheticProcFs::new();
        procfs.spawn_process(1, 10, "/bin/app");
        let o1 = procfs.create_file(1, "/tmp/public", b"PUB");
        let _o2 = procfs.create_file(1, "/etc/secret", b"SEC");
        procfs.open_fd_for_path(1, 10, 3, "/tmp/public").unwrap();
        let h = procfs
            .open_proc_node(1, 10, ProcNodeKind::FdMagicLink(3))
            .unwrap();
        assert_eq!(h.bound_object_id, Some(o1));
        procfs.open_fd_for_path(1, 10, 3, "/etc/secret").unwrap();
        assert_eq!(
            procfs.resolve_fd_magic_link(&h, false),
            Err(ProcError::BadFd(3))
        );
        assert_eq!(procfs.read_proc_node(&h), Err(ProcError::BadFd(3)));
    }

    #[test]
    fn mcp_gateway_rejects_zero_or_duplicate_method_id_and_checks_session_first() {
        let mut alloc = AllocBudget::unlimited();
        let mut gw = McpGateway::new();
        assert_eq!(
            gw.register_tool(
                ToolDef {
                    tool_id: 1,
                    method_id: 0,
                    category_tag: 1,
                    required_cap: 1,
                    tier: ToolTier::Core,
                    requires_non_zero_arg: true,
                },
                &mut alloc
            ),
            Err(GatewayError::InvalidConfig)
        );
        gw.register_tool(
            ToolDef {
                tool_id: 1,
                method_id: 100,
                category_tag: 1,
                required_cap: 1,
                tier: ToolTier::Core,
                requires_non_zero_arg: true,
            },
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            gw.register_tool(
                ToolDef {
                    tool_id: 2,
                    method_id: 100,
                    category_tag: 1,
                    required_cap: 0,
                    tier: ToolTier::Core,
                    requires_non_zero_arg: false,
                },
                &mut alloc
            ),
            Err(GatewayError::InvalidConfig)
        );
        assert_eq!(
            gw.invoke_mcp(
                999,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id: 1,
                    arg_value: 0,
                }
            ),
            McpResponse::ProtocolError(ProtocolErrorCode::InvalidRequest)
        );
        assert_eq!(gw.invocations_logged(), 0);
    }

    #[test]
    fn evidence_waiters_admit_on_drain_and_prune_cancelled() {
        let mut alloc = AllocBudget::unlimited();
        let mut rt = EvidenceRuntime::try_new(1, 1, 1, 4, &mut alloc).unwrap();
        rt.register_zone(1, 0, 1024, &mut alloc).unwrap();
        let r = rt.try_reserve_ordinary_sync(1, &mut alloc).unwrap();
        let w1 = rt
            .enqueue_blocking_audit_wait(1, AuditKind::FlowDenial, &mut alloc)
            .unwrap();
        let w2 = rt
            .enqueue_blocking_audit_wait(1, AuditKind::FlowDenial, &mut alloc)
            .unwrap();
        rt.cancel_blocking_wait(w1).unwrap();
        assert_eq!(rt.waiter_admitted(w2), Some(false));
        rt.release_reservation(r.id).unwrap();
        assert_eq!(rt.waiter_admitted(w1), None);
        assert_eq!(rt.waiter_admitted(w2), Some(true));
        assert!(rt.take_admitted_waiter(w2));
        assert_eq!(rt.waiter_admitted(w2), None);
    }

    #[test]
    fn label_flow_rejects_duplicate_output_and_allows_private_to_private_sink() {
        let mut k = LabelFlowKernel::new();
        k.create_address_space(1, ConfidentialityLevel::Public);
        k.attach_thread(10, 1).unwrap();
        k.queue_output(
            1,
            10,
            ConfidentialityLevel::Private,
            ConfidentialityLevel::Private,
            true,
            16,
        )
        .unwrap();
        assert!(
            k.queue_output(
                1,
                10,
                ConfidentialityLevel::Public,
                ConfidentialityLevel::Public,
                false,
                8
            )
            .is_err()
        );
        assert_eq!(k.dispatch_output(1, true), Ok(16));
        k.verify_serialized_history().unwrap();
    }

    #[test]
    fn tcp_stream_in_window_rst_sends_challenge_ack_without_resetting() {
        let link = L2LinkConfig {
            local_mac: [0x02, 0, 0, 0, 0, 1],
            gateway_mac: [0x02, 0, 0, 0, 0, 2],
            local_ip: [10, 0, 2, 15],
            remote_ip: [10, 0, 2, 2],
            local_port: 40_000,
            remote_port: 80,
            seed: 1,
        };
        let mut alloc = AllocBudget::unlimited();
        let mut stream = TcpStream::new(link);
        let mut peer_seq = 5_000u32;
        let mut peer_ack = 0u32;
        let mut handshake_done = false;
        stream
            .run(
                StreamCall::Connect,
                8,
                |tx, rx, _| {
                    if let Some(tx) = tx {
                        let (_, _, h, _) = decode_tcp_eth_frame(tx).unwrap();
                        if (h.flags & TCP_SYN) != 0 && !handshake_done {
                            peer_ack = h.seq.wrapping_add(1);
                            handshake_done = true;
                            let sa = TcpHeader {
                                src_port: link.remote_port,
                                dst_port: link.local_port,
                                seq: peer_seq,
                                ack: peer_ack,
                                flags: TCP_SYN | TCP_ACK,
                                window: 4096,
                            };
                            peer_seq = peer_seq.wrapping_add(1);
                            let n = encode_tcp_eth_frame(
                                link.gateway_mac,
                                link.local_mac,
                                link.remote_ip,
                                link.local_ip,
                                1,
                                sa,
                                &[],
                                rx,
                            )
                            .unwrap();
                            return Ok(Some(n));
                        }
                    }
                    Ok(None)
                },
                &mut alloc,
            )
            .unwrap();

        // In-window RST with seq != rcv_nxt must elicit a challenge ACK and NOT reset!
        let mut challenge_ack_seen = false;
        let mut sent_forged = false;
        let res = stream.run(
            StreamCall::Receive,
            4,
            |tx, rx, _| {
                if let Some(tx) = tx {
                    let (_, _, h, _) = decode_tcp_eth_frame(tx).unwrap();
                    if (h.flags & TCP_ACK) != 0 && h.ack == peer_seq {
                        challenge_ack_seen = true;
                    }
                }
                if !sent_forged {
                    sent_forged = true;
                    let bad_rst = TcpHeader {
                        src_port: link.remote_port,
                        dst_port: link.local_port,
                        seq: peer_seq.wrapping_add(10),
                        ack: peer_ack,
                        flags: TCP_RST,
                        window: 0,
                    };
                    let n = encode_tcp_eth_frame(
                        link.gateway_mac,
                        link.local_mac,
                        link.remote_ip,
                        link.local_ip,
                        2,
                        bad_rst,
                        &[],
                        rx,
                    )
                    .unwrap();
                    return Ok(Some(n));
                }
                Ok(None)
            },
            &mut alloc,
        );
        assert_eq!(res, Err(StreamError::TimedOut));
        assert!(!stream.was_reset());
        assert!(challenge_ack_seen);
    }
}
