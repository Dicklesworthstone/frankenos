//! `NET.01 G1` (`fos-gmu0o.10`): Sans-IO RFC packet-script language, deterministic
//! interpreter, and all-parser fuzzing & seeded-defect harness.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use fos_frame_sync::AllocBudget;

use super::{
    ARP_LEN, IPV4_MIN_HEADER_LEN, MAX_PACKET_BYTES, NeighborTable, NetError, PacketPool, TCP_ACK,
    TCP_HEADER_LEN, TCP_RST, TcpEndpoint, TcpHeader, TcpSegment, TcpState, decode_arp, decode_eth,
    decode_icmp_error, decode_ipv4, decode_ipv6_fragment, decode_tcp_ipv4, decode_udp_ipv4,
    encode_tcp_ipv4,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointRole {
    Client,
    Server,
}

impl EndpointRole {
    fn parse(tok: &str) -> Result<Self, String> {
        match tok {
            "client" => Ok(Self::Client),
            "server" => Ok(Self::Server),
            other => Err(format!("unknown endpoint role `{other}`")),
        }
    }
}

fn parse_tcp_state(tok: &str) -> Result<TcpState, String> {
    match tok {
        "Closed" => Ok(TcpState::Closed),
        "Listen" => Ok(TcpState::Listen),
        "SynSent" => Ok(TcpState::SynSent),
        "SynReceived" => Ok(TcpState::SynReceived),
        "Established" => Ok(TcpState::Established),
        "FinWait1" => Ok(TcpState::FinWait1),
        "CloseWait" => Ok(TcpState::CloseWait),
        other => Err(format!("unknown TcpState `{other}`")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptStep {
    Connect {
        save_id: String,
        now_ms: u64,
    },
    Send {
        who: EndpointRole,
        save_id: String,
        payload: Vec<u8>,
        now_ms: u64,
    },
    Deliver {
        seg_id: String,
        to: EndpointRole,
        now_ms: u64,
        reply_id: Option<String>,
    },
    DropSeg {
        seg_id: String,
    },
    Dup {
        seg_id: String,
        to: EndpointRole,
        now_ms: u64,
        reply_id: Option<String>,
    },
    Timer {
        who: EndpointRole,
        now_ms: u64,
        save_id: Option<String>,
    },
    Close {
        who: EndpointRole,
        now_ms: u64,
        save_id: Option<String>,
    },
    Reset {
        who: EndpointRole,
        save_id: Option<String>,
    },
    InjectRst {
        to: EndpointRole,
        seq_offset: i32,
        now_ms: u64,
        reply_id: Option<String>,
    },
    Expect {
        key: String,
        value: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketScript {
    pub name: String,
    pub rfc_section: String,
    pub initial_cwnd: Option<u32>,
    pub link_queue_max: Option<u32>,
    pub steps: Vec<ScriptStep>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptOutcome {
    pub name: String,
    pub rfc_section: String,
    pub client_state: TcpState,
    pub server_state: TcpState,
    pub server_delivered_len: usize,
    pub client_delivered_len: usize,
    pub client_cwnd: u32,
    pub client_ssthresh: u32,
    pub client_fast_retransmits: u32,
    pub client_rto_retransmits: u32,
    pub client_in_recovery: bool,
    pub congestion_blocked: u32,
    pub max_inflight: u32,
    pub trace_lines: Vec<String>,
}

/// Parse a deterministic `.pkt` packet script. Refuses scripts missing `script` or `rfc` headers.
pub fn parse_packet_script(src: &str) -> Result<PacketScript, String> {
    let mut name: Option<String> = None;
    let mut rfc_section: Option<String> = None;
    let mut initial_cwnd: Option<u32> = None;
    let mut link_queue_max: Option<u32> = None;
    let mut steps = Vec::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "script" => {
                if parts.len() != 2 {
                    return Err(format!("line {line_no}: expected `script <name>`"));
                }
                name = Some(parts[1].to_string());
            }
            "rfc" => {
                if parts.len() < 2 {
                    return Err(format!("line {line_no}: expected `rfc <section>`"));
                }
                rfc_section = Some(parts[1..].join(" "));
            }
            "initial_cwnd" => {
                if parts.len() != 2 {
                    return Err(format!("line {line_no}: expected `initial_cwnd <bytes>`"));
                }
                let v = parts[1]
                    .parse::<u32>()
                    .map_err(|_| format!("line {line_no}: invalid u32 `{}`", parts[1]))?;
                initial_cwnd = Some(v);
            }
            "link_queue_max" => {
                if parts.len() != 2 {
                    return Err(format!("line {line_no}: expected `link_queue_max <bytes>`"));
                }
                let v = parts[1]
                    .parse::<u32>()
                    .map_err(|_| format!("line {line_no}: invalid u32 `{}`", parts[1]))?;
                link_queue_max = Some(v);
            }
            "connect" => {
                if parts.len() != 3 {
                    return Err(format!("line {line_no}: expected `connect <id> <ms>`"));
                }
                let now_ms = parts[2]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[2]))?;
                steps.push(ScriptStep::Connect {
                    save_id: parts[1].to_string(),
                    now_ms,
                });
            }
            "send" => {
                if parts.len() != 5 {
                    return Err(format!(
                        "line {line_no}: expected `send <client|server> <id> <ascii> <ms>`"
                    ));
                }
                let who = EndpointRole::parse(parts[1])?;
                let now_ms = parts[4]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[4]))?;
                steps.push(ScriptStep::Send {
                    who,
                    save_id: parts[2].to_string(),
                    payload: parts[3].as_bytes().to_vec(),
                    now_ms,
                });
            }
            "send_repeat" => {
                if parts.len() != 6 {
                    return Err(format!(
                        "line {line_no}: expected `send_repeat <client|server> <id> <char> <count> <ms>`"
                    ));
                }
                let who = EndpointRole::parse(parts[1])?;
                let b = parts[3]
                    .as_bytes()
                    .first()
                    .copied()
                    .ok_or_else(|| format!("line {line_no}: empty repeat char"))?;
                let count = parts[4]
                    .parse::<usize>()
                    .map_err(|_| format!("line {line_no}: invalid count `{}`", parts[4]))?;
                if count == 0 || count > 128 {
                    return Err(format!(
                        "line {line_no}: repeat count {count} out of 1..=128"
                    ));
                }
                let now_ms = parts[5]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[5]))?;
                let mut payload = Vec::with_capacity(count);
                payload.resize(count, b);
                steps.push(ScriptStep::Send {
                    who,
                    save_id: parts[2].to_string(),
                    payload,
                    now_ms,
                });
            }
            "deliver" => {
                if !(4..=5).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `deliver <id> <client|server> <ms> [reply_id]`"
                    ));
                }
                let to = EndpointRole::parse(parts[2])?;
                let now_ms = parts[3]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[3]))?;
                steps.push(ScriptStep::Deliver {
                    seg_id: parts[1].to_string(),
                    to,
                    now_ms,
                    reply_id: parts.get(4).map(|s| (*s).to_string()),
                });
            }
            "drop" => {
                if parts.len() != 2 {
                    return Err(format!("line {line_no}: expected `drop <id>`"));
                }
                steps.push(ScriptStep::DropSeg {
                    seg_id: parts[1].to_string(),
                });
            }
            "dup" => {
                if !(4..=5).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `dup <id> <client|server> <ms> [reply_id]`"
                    ));
                }
                let to = EndpointRole::parse(parts[2])?;
                let now_ms = parts[3]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[3]))?;
                steps.push(ScriptStep::Dup {
                    seg_id: parts[1].to_string(),
                    to,
                    now_ms,
                    reply_id: parts.get(4).map(|s| (*s).to_string()),
                });
            }
            "timer" => {
                if !(3..=4).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `timer <client|server> <ms> [save_id]`"
                    ));
                }
                let who = EndpointRole::parse(parts[1])?;
                let now_ms = parts[2]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[2]))?;
                steps.push(ScriptStep::Timer {
                    who,
                    now_ms,
                    save_id: parts.get(3).map(|s| (*s).to_string()),
                });
            }
            "close" => {
                if !(3..=4).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `close <client|server> <ms> [save_id]`"
                    ));
                }
                let who = EndpointRole::parse(parts[1])?;
                let now_ms = parts[2]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[2]))?;
                steps.push(ScriptStep::Close {
                    who,
                    now_ms,
                    save_id: parts.get(3).map(|s| (*s).to_string()),
                });
            }
            "reset" => {
                if !(2..=3).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `reset <client|server> [save_id]`"
                    ));
                }
                let who = EndpointRole::parse(parts[1])?;
                steps.push(ScriptStep::Reset {
                    who,
                    save_id: parts.get(2).map(|s| (*s).to_string()),
                });
            }
            "inject_rst" => {
                if !(4..=5).contains(&parts.len()) {
                    return Err(format!(
                        "line {line_no}: expected `inject_rst <client|server> <seq_offset> <ms> [reply_id]`"
                    ));
                }
                let to = EndpointRole::parse(parts[1])?;
                let seq_offset = parts[2]
                    .parse::<i32>()
                    .map_err(|_| format!("line {line_no}: invalid seq_offset `{}`", parts[2]))?;
                let now_ms = parts[3]
                    .parse::<u64>()
                    .map_err(|_| format!("line {line_no}: invalid ms `{}`", parts[3]))?;
                steps.push(ScriptStep::InjectRst {
                    to,
                    seq_offset,
                    now_ms,
                    reply_id: parts.get(4).map(|s| (*s).to_string()),
                });
            }
            "expect" => {
                if parts.len() < 3 {
                    return Err(format!("line {line_no}: expected `expect <key> <value>`"));
                }
                steps.push(ScriptStep::Expect {
                    key: parts[1].to_string(),
                    value: parts[2..].join(" "),
                });
            }
            other => return Err(format!("line {line_no}: unknown command `{other}`")),
        }
    }

    let name = name.ok_or_else(|| "missing required `script <name>` header".to_string())?;
    let rfc_section =
        rfc_section.ok_or_else(|| "missing required `rfc <section>` header".to_string())?;
    if !rfc_section.starts_with("RFC ") {
        return Err(format!(
            "script `{name}` rfc header must name an RFC section, got `{rfc_section}`"
        ));
    }
    if steps.is_empty() {
        return Err(format!("script `{name}` has no steps"));
    }
    Ok(PacketScript {
        name,
        rfc_section,
        initial_cwnd,
        link_queue_max,
        steps,
    })
}

fn wire_roundtrip(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    seg: &TcpSegment,
) -> Result<TcpSegment, String> {
    let mut raw = [0u8; 256];
    let n = encode_tcp_ipv4(src_ip, dst_ip, seg.hdr, seg.payload_slice(), &mut raw)
        .map_err(|e| format!("encode_tcp_ipv4 failed: {e:?}"))?;
    let (hdr, body) = decode_tcp_ipv4(src_ip, dst_ip, &raw[..n])
        .map_err(|e| format!("decode_tcp_ipv4: {e:?}"))?;
    let mut payload = [0u8; 128];
    payload[..body.len()].copy_from_slice(body);
    Ok(TcpSegment {
        hdr,
        len: body.len(),
        payload,
    })
}

/// Execute a parsed [`PacketScript`] deterministically against the sans-IO [`TcpEndpoint`]
/// cores over real checksummed TCP+IPv4 wire segments.
///
/// Pass `cc_override = Some(false)` ONLY in negative-control runs to prove that removing
/// NewReno congestion control causes slow-link scripts to fail.
pub fn run_packet_script(
    script: &PacketScript,
    cc_override: Option<bool>,
) -> Result<ScriptOutcome, String> {
    let ip_c = [10, 42, 0, 1];
    let ip_s = [10, 42, 0, 2];
    let mut alloc = AllocBudget::unlimited();
    let mut client = TcpEndpoint::new(0x5C01_0001, ip_c, 40000, ip_s, 8080, false);
    let mut server = TcpEndpoint::new(0x5C01_0002, ip_s, 8080, ip_c, 40000, true);
    if let Some(cwnd) = script.initial_cwnd {
        client.set_initial_cwnd(cwnd);
    }
    if let Some(enabled) = cc_override {
        client.set_congestion_control(enabled);
        server.set_congestion_control(enabled);
    }

    let mut segs: BTreeMap<String, (EndpointRole, TcpSegment)> = BTreeMap::new();
    let mut dropped: BTreeMap<String, bool> = BTreeMap::new();
    let mut congestion_blocked = 0u32;
    let mut max_inflight = 0u32;
    let mut trace_lines = Vec::new();

    for (step_idx, step) in script.steps.iter().enumerate() {
        match step {
            ScriptStep::Connect { save_id, now_ms } => {
                let syn = client
                    .connect(*now_ms, &mut alloc)
                    .map_err(|e| format!("step {step_idx} connect: {e:?}"))?;
                segs.insert(save_id.clone(), (EndpointRole::Client, syn));
                trace_lines.push(format!("step={step_idx} connect id={save_id} t={now_ms}"));
            }
            ScriptStep::Send {
                who,
                save_id,
                payload,
                now_ms,
            } => {
                let ep = match who {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                match ep.send_data(payload, *now_ms, &mut alloc) {
                    Ok(seg) => {
                        if *who == EndpointRole::Client {
                            max_inflight = max_inflight.max(ep.bytes_in_flight());
                        }
                        segs.insert(save_id.clone(), (*who, seg));
                        trace_lines.push(format!(
                            "step={step_idx} send who={who:?} id={save_id} len={} inflight={} cwnd={}",
                            payload.len(),
                            ep.bytes_in_flight(),
                            ep.cwnd
                        ));
                    }
                    Err(NetError::CongestionWindowFull) => {
                        congestion_blocked += 1;
                        trace_lines.push(format!(
                            "step={step_idx} send_blocked who={who:?} id={save_id} inflight={} cwnd={}",
                            ep.bytes_in_flight(),
                            ep.cwnd
                        ));
                    }
                    Err(e) => return Err(format!("step {step_idx} send {save_id}: {e:?}")),
                }
            }
            ScriptStep::Deliver {
                seg_id,
                to,
                now_ms,
                reply_id,
            }
            | ScriptStep::Dup {
                seg_id,
                to,
                now_ms,
                reply_id,
            } => {
                let is_dup = matches!(step, ScriptStep::Dup { .. });
                if !is_dup && dropped.get(seg_id).copied().unwrap_or(false) {
                    return Err(format!(
                        "step {step_idx}: attempted to deliver dropped `{seg_id}`"
                    ));
                }
                let &(from, seg) = segs
                    .get(seg_id)
                    .ok_or_else(|| format!("step {step_idx}: unknown segment `{seg_id}`"))?;
                let (src_ip, dst_ip) = match from {
                    EndpointRole::Client => (ip_c, ip_s),
                    EndpointRole::Server => (ip_s, ip_c),
                };
                let wire = wire_roundtrip(src_ip, dst_ip, &seg)?;
                let target = match to {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                let reply = target
                    .on_segment(&wire, *now_ms, &mut alloc)
                    .map_err(|e| format!("step {step_idx} deliver `{seg_id}`: {e:?}"))?;
                if let (Some(rid), Some(rseg)) = (reply_id, reply) {
                    segs.insert(rid.clone(), (*to, rseg));
                }
                trace_lines.push(format!(
                    "step={step_idx} {} id={seg_id} to={to:?} t={now_ms} reply={} c_cwnd={} c_rec={}",
                    if is_dup { "dup" } else { "deliver" },
                    reply.is_some(),
                    client.cwnd,
                    client.in_recovery
                ));
            }
            ScriptStep::DropSeg { seg_id } => {
                if !segs.contains_key(seg_id) {
                    return Err(format!("step {step_idx}: cannot drop unknown `{seg_id}`"));
                }
                dropped.insert(seg_id.clone(), true);
                trace_lines.push(format!("step={step_idx} drop id={seg_id}"));
            }
            ScriptStep::Timer {
                who,
                now_ms,
                save_id,
            } => {
                let ep = match who {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                let retx = ep
                    .on_timer(*now_ms, &mut alloc)
                    .map_err(|e| format!("step {step_idx} timer: {e:?}"))?;
                if let (Some(sid), Some(seg)) = (save_id, retx) {
                    segs.insert(sid.clone(), (*who, seg));
                }
                trace_lines.push(format!(
                    "step={step_idx} timer who={who:?} t={now_ms} retx={} cwnd={}",
                    retx.is_some(),
                    ep.cwnd
                ));
            }
            ScriptStep::Close {
                who,
                now_ms,
                save_id,
            } => {
                let ep = match who {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                let fin = ep
                    .close(*now_ms, &mut alloc)
                    .map_err(|e| format!("step {step_idx} close: {e:?}"))?;
                if let Some(sid) = save_id {
                    segs.insert(sid.clone(), (*who, fin));
                }
                trace_lines.push(format!("step={step_idx} close who={who:?} t={now_ms}"));
            }
            ScriptStep::Reset { who, save_id } => {
                let ep = match who {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                let rst = ep
                    .reset()
                    .map_err(|e| format!("step {step_idx} reset: {e:?}"))?;
                if let Some(sid) = save_id {
                    segs.insert(sid.clone(), (*who, rst));
                }
                trace_lines.push(format!("step={step_idx} reset who={who:?}"));
            }
            ScriptStep::InjectRst {
                to,
                seq_offset,
                now_ms,
                reply_id,
            } => {
                let (src_ip, dst_ip, src_port, dst_port, rcv_nxt, snd_nxt) = match to {
                    EndpointRole::Client => (
                        ip_s,
                        ip_c,
                        server.local_port,
                        client.local_port,
                        client.rcv_nxt,
                        client.snd_nxt,
                    ),
                    EndpointRole::Server => (
                        ip_c,
                        ip_s,
                        client.local_port,
                        server.local_port,
                        server.rcv_nxt,
                        server.snd_nxt,
                    ),
                };
                let rst_seg = TcpSegment {
                    hdr: TcpHeader {
                        src_port,
                        dst_port,
                        seq: rcv_nxt.wrapping_add(*seq_offset as u32),
                        ack: snd_nxt,
                        flags: TCP_RST | TCP_ACK,
                        window: 0,
                    },
                    len: 0,
                    payload: [0u8; 128],
                };
                let wire = wire_roundtrip(src_ip, dst_ip, &rst_seg)?;
                let target = match to {
                    EndpointRole::Client => &mut client,
                    EndpointRole::Server => &mut server,
                };
                let reply = target
                    .on_segment(&wire, *now_ms, &mut alloc)
                    .map_err(|e| format!("step {step_idx} inject_rst: {e:?}"))?;
                if let (Some(rid), Some(rseg)) = (reply_id, reply) {
                    segs.insert(rid.clone(), (*to, rseg));
                }
                trace_lines.push(format!(
                    "step={step_idx} inject_rst to={to:?} off={seq_offset} state={:?} reply={}",
                    target.state,
                    reply.is_some()
                ));
            }
            ScriptStep::Expect { key, value } => {
                let ok = match key.as_str() {
                    "client_state" => client.state == parse_tcp_state(value)?,
                    "server_state" => server.state == parse_tcp_state(value)?,
                    "server_delivered" => server.delivered_bytes() == value.as_bytes(),
                    "server_delivered_len" => {
                        server.delivered_bytes().len()
                            == value
                                .parse::<usize>()
                                .map_err(|_| format!("invalid usize `{value}`"))?
                    }
                    "client_delivered" => client.delivered_bytes() == value.as_bytes(),
                    "client_delivered_len" => {
                        client.delivered_bytes().len()
                            == value
                                .parse::<usize>()
                                .map_err(|_| format!("invalid usize `{value}`"))?
                    }
                    "client_cwnd_ge" => {
                        client.cwnd
                            >= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "client_cwnd_le" => {
                        client.cwnd
                            <= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "client_ssthresh_le" => {
                        client.ssthresh
                            <= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "client_fast_retransmits_ge" => {
                        client.fast_retransmit_count
                            >= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "client_rto_retransmits_ge" => {
                        client.retransmit_count
                            >= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "client_in_recovery" => {
                        let want = value == "true";
                        client.in_recovery == want
                    }
                    "congestion_blocked_ge" => {
                        congestion_blocked
                            >= value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid u32 `{value}`"))?
                    }
                    "reply_present" => {
                        let mut sp = value.split_whitespace();
                        let rid = sp.next().ok_or_else(|| {
                            "reply_present requires `<id> <true|false>`".to_string()
                        })?;
                        let want = sp.next() == Some("true");
                        segs.contains_key(rid) == want
                    }
                    "link_queue_ok" => {
                        let limit = script.link_queue_max.unwrap_or(u32::MAX);
                        max_inflight <= limit
                    }
                    other => return Err(format!("step {step_idx}: unknown expect `{other}`")),
                };
                if !ok {
                    return Err(format!(
                        "script `{}` ({}) failed assertion at step {step_idx}: expect {key} {value} (client_state={:?} server_state={:?} cwnd={} ssthresh={} fast_retx={} rto_retx={} in_recovery={} blocked={} max_inflight={} link_max={:?})",
                        script.name,
                        script.rfc_section,
                        client.state,
                        server.state,
                        client.cwnd,
                        client.ssthresh,
                        client.fast_retransmit_count,
                        client.retransmit_count,
                        client.in_recovery,
                        congestion_blocked,
                        max_inflight,
                        script.link_queue_max,
                    ));
                }
            }
        }
    }

    Ok(ScriptOutcome {
        name: script.name.clone(),
        rfc_section: script.rfc_section.clone(),
        client_state: client.state,
        server_state: server.state,
        server_delivered_len: server.delivered_bytes().len(),
        client_delivered_len: client.delivered_bytes().len(),
        client_cwnd: client.cwnd,
        client_ssthresh: client.ssthresh,
        client_fast_retransmits: client.fast_retransmit_count,
        client_rto_retransmits: client.retransmit_count,
        client_in_recovery: client.in_recovery,
        congestion_blocked,
        max_inflight,
        trace_lines,
    })
}

// ============================================================================
// All-8-Parsers Fuzz Targets & Seeded Defect Controls (`fos-gmu0o.10`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd)]
pub enum ParserTarget {
    Eth,
    Arp,
    Ipv4,
    Ipv6Frag,
    Icmp,
    Udp,
    Tcp,
    PacketScript,
}

impl ParserTarget {
    pub const ALL: [Self; 8] = [
        Self::Eth,
        Self::Arp,
        Self::Ipv4,
        Self::Ipv6Frag,
        Self::Icmp,
        Self::Udp,
        Self::Tcp,
        Self::PacketScript,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eth => "eth",
            Self::Arp => "arp",
            Self::Ipv4 => "ipv4",
            Self::Ipv6Frag => "ipv6_frag",
            Self::Icmp => "icmp",
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::PacketScript => "packet_script",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == name)
    }
}

/// Run one fuzz input against `target`, enforcing total safety, zero leaks, and
/// structural parser postconditions.
pub fn fuzz_parser(target: ParserTarget, input: &[u8]) -> Result<(), String> {
    let ip_a = [10, 0, 0, 1];
    let ip_b = [10, 0, 0, 2];
    let mut alloc = AllocBudget::unlimited();
    match target {
        ParserTarget::Eth => {
            if let Ok((_hdr, payload)) = decode_eth(input)
                && payload.len() > input.len()
            {
                return Err("eth payload exceeded input bounds".into());
            }
            if input.len() <= MAX_PACKET_BYTES {
                let mut pool =
                    PacketPool::try_new(2, &mut alloc).map_err(|e| format!("pool init: {e:?}"))?;
                let h = pool
                    .alloc_from_slice(input)
                    .map_err(|e| format!("pool alloc: {e:?}"))?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fuzz target feeds malformed frames and checks PacketPool slot-leak invariants afterward"
                )]
                let _ = pool.parse_and_release_eth_ipv4(h);
                if pool.owned_count() != 0 {
                    return Err("eth parser leaked PacketPool slot".into());
                }
                pool.verify_invariants()
                    .map_err(|e| format!("pool invariant: {e:?}"))?;
            }
        }
        ParserTarget::Arp => {
            if let Ok(pkt) = decode_arp(input)
                && pkt.oper != 1
                && pkt.oper != 2
            {
                return Err("arp accepted invalid opcode".into());
            }
            let mut tbl = NeighborTable::new();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fuzz target exercises ARP parser crash-freedom on arbitrary malformed frames"
            )]
            let _ = tbl.process_arp_frame(input, 100, &mut alloc);
        }
        ParserTarget::Ipv4 => {
            if let Ok((hdr, payload)) = decode_ipv4(input) {
                let ihl = usize::from(input[0] & 0x0F) * 4;
                let total = hdr.total_len as usize;
                if ihl < IPV4_MIN_HEADER_LEN
                    || total < ihl
                    || total > input.len()
                    || payload.len() != total - ihl
                {
                    return Err(format!(
                        "ipv4 postcondition violated: ihl={ihl} total={total} input={} payload={}",
                        input.len(),
                        payload.len()
                    ));
                }
            }
        }
        ParserTarget::Ipv6Frag => {
            if let Ok((_hdr, payload)) = decode_ipv6_fragment(input)
                && payload.len() > input.len()
            {
                return Err("ipv6_frag payload exceeded input bounds".into());
            }
        }
        ParserTarget::Icmp => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fuzz target exercises ICMP error parser crash-freedom on arbitrary bytes"
            )]
            let _ = decode_icmp_error(input);
        }
        ParserTarget::Udp => {
            if let Ok((_sp, _dp, body)) = decode_udp_ipv4(ip_a, ip_b, input)
                && body.len() > input.len()
            {
                return Err("udp payload exceeded input bounds".into());
            }
        }
        ParserTarget::Tcp => {
            if let Ok((_hdr, body)) = decode_tcp_ipv4(ip_a, ip_b, input)
                && (input.len() < TCP_HEADER_LEN || body.len() > input.len() - TCP_HEADER_LEN)
            {
                return Err("tcp payload exceeded input bounds".into());
            }
        }
        ParserTarget::PacketScript => {
            if let Ok(text) = core::str::from_utf8(input) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fuzz target exercises packet-script parser crash-freedom on arbitrary UTF-8"
                )]
                let _ = parse_packet_script(text);
            }
        }
    }
    Ok(())
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn mutate_bytes(seed_bytes: &[u8], rng: &mut u64) -> Vec<u8> {
    let mut out = seed_bytes.to_vec();
    let op = splitmix64(rng) % 5;
    match op {
        0 => {
            // Bit flip
            if !out.is_empty() {
                let idx = (splitmix64(rng) as usize) % out.len();
                let bit = 1u8 << (splitmix64(rng) % 8);
                out[idx] ^= bit;
            }
        }
        1 => {
            // Truncate
            if !out.is_empty() {
                let new_len = (splitmix64(rng) as usize) % out.len();
                out.truncate(new_len);
            }
        }
        2 => {
            // Extend with boundary bytes
            let add = 1 + ((splitmix64(rng) as usize) % 16);
            let fill = [0x00u8, 0xFF, 0x01, 0x45, 0x60, 0x7F][(splitmix64(rng) as usize) % 6];
            for _ in 0..add {
                if out.len() < MAX_PACKET_BYTES + 32 {
                    out.push(fill);
                }
            }
        }
        3 => {
            // Overwrite 2-byte boundary field
            if out.len() >= 2 {
                let idx = (splitmix64(rng) as usize) % (out.len() - 1);
                let val = [0u16, 1, 4, 19, 20, 65535][(splitmix64(rng) as usize) % 6].to_be_bytes();
                out[idx] = val[0];
                out[idx + 1] = val[1];
            }
        }
        _ => {
            // Splice / zero byte
            if !out.is_empty() {
                let idx = (splitmix64(rng) as usize) % out.len();
                out[idx] = (splitmix64(rng) & 0xFF) as u8;
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzCampaignStats {
    pub parsers_covered: usize,
    pub corpus_inputs: usize,
    pub mutated_inputs: usize,
    pub seeded_defects_caught: usize,
}

/// Fuzz all 8 parsers across their stored corpus seeds plus `mutations_per_seed`
/// deterministic mutations per seed.
pub fn run_parser_fuzz_campaign(
    corpus: &[(ParserTarget, Vec<u8>)],
    mutations_per_seed: usize,
    seed: u64,
) -> Result<FuzzCampaignStats, String> {
    let mut rng = seed;
    let mut covered = [false; 8];
    let mut mutated_inputs = 0usize;

    for (target, bytes) in corpus {
        let idx = ParserTarget::ALL
            .iter()
            .position(|t| t == target)
            .ok_or("unknown parser target")?;
        covered[idx] = true;
        fuzz_parser(*target, bytes)?;
        for _ in 0..mutations_per_seed {
            let m = mutate_bytes(bytes, &mut rng);
            fuzz_parser(*target, &m)?;
            mutated_inputs += 1;
        }
    }
    let parsers_covered = covered.iter().filter(|&&c| c).count();
    if parsers_covered != ParserTarget::ALL.len() {
        return Err(format!(
            "incomplete parser fuzz coverage: {parsers_covered}/{}",
            ParserTarget::ALL.len()
        ));
    }
    let seeded_defects_caught = run_seeded_parser_defect_controls(corpus)?;
    Ok(FuzzCampaignStats {
        parsers_covered,
        corpus_inputs: corpus.len(),
        mutated_inputs,
        seeded_defects_caught,
    })
}

/// Negative controls: three seeded parser defects MUST each be caught by the stored corpus!
pub fn run_seeded_parser_defect_controls(
    corpus: &[(ParserTarget, Vec<u8>)],
) -> Result<usize, String> {
    let mut caught = 0usize;

    // Seeded defect 1: IPv4 parser that forgets `total_len < ihl` guard.
    let mut caught_ipv4 = false;
    for (target, bytes) in corpus {
        if *target == ParserTarget::Ipv4 && bytes.len() >= IPV4_MIN_HEADER_LEN {
            let ver = bytes[0] >> 4;
            let ihl = ((bytes[0] & 0x0F) as usize) * 4;
            let total_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
            let buggy_accepts = ver == 4 && ihl >= IPV4_MIN_HEADER_LEN && total_len < ihl;
            if buggy_accepts && decode_ipv4(bytes).is_err() {
                caught_ipv4 = true;
                break;
            }
        }
    }
    if caught_ipv4 {
        caught += 1;
    } else {
        return Err(
            "seeded parser defect 1 (ipv4 total_len < ihl) was NOT caught by corpus".into(),
        );
    }

    // Seeded defect 2: TCP parser that forgets `data_offset < 5` guard.
    let mut caught_tcp = false;
    let ip_a = [10, 0, 0, 1];
    let ip_b = [10, 0, 0, 2];
    for (target, bytes) in corpus {
        if *target == ParserTarget::Tcp && bytes.len() >= TCP_HEADER_LEN {
            let data_off = (bytes[12] >> 4) as usize;
            let buggy_accepts = data_off < 5;
            if buggy_accepts && decode_tcp_ipv4(ip_a, ip_b, bytes).is_err() {
                caught_tcp = true;
                break;
            }
        }
    }
    if caught_tcp {
        caught += 1;
    } else {
        return Err("seeded parser defect 2 (tcp data_offset < 5) was NOT caught by corpus".into());
    }

    // Seeded defect 3: ARP parser that forgets `hlen == 6 && plen == 4` guard.
    let mut caught_arp = false;
    for (target, bytes) in corpus {
        if *target == ParserTarget::Arp && bytes.len() >= ARP_LEN {
            let hlen = bytes[4];
            let plen = bytes[5];
            let oper = u16::from_be_bytes([bytes[6], bytes[7]]);
            let buggy_accepts = (oper == 1 || oper == 2) && (hlen != 6 || plen != 4);
            if buggy_accepts && decode_arp(bytes).is_err() {
                caught_arp = true;
                break;
            }
        }
    }
    if caught_arp {
        caught += 1;
    } else {
        return Err("seeded parser defect 3 (arp hlen/plen guard) was NOT caught by corpus".into());
    }

    Ok(caught)
}
