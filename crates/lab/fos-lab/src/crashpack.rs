//! `LAB.05` G1 (`fos-4yc`, `fos-z8o`, `fos-ngq`, `fos-abb`, plan §§29.2, 29.4):
//! - Three-step race discovery + delta-debugging schedule shrinker (reducing a
//!   10,000-step padded failing schedule to its 3-step minimal witness while
//!   preserving the exact violated transition).
//! - Tamper-proof Crashpack v1 provenance serialization, pre-execution SHA-256
//!   verification, replay, shrink, and `Simulated` vs `Native` non-replayable
//!   separation.
//! - Dual-ISA (`x86_64` + `aarch64`) executable replay reduction rejecting
//!   unrelated same-exit-code failures and explicitly reporting unmodeled
//!   physical/SMP replay gaps while preserving original capture provenance.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::cpu::dpor::{AccessMode, OrderingKind, StepSpec, compare_bounded_preemptions};

// ---------------------------------------------------------------------------
// Zero-dependency safe SHA-256
// ---------------------------------------------------------------------------

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (chunks, _) = block.as_chunks::<4>();
    for (slot, chunk) in w[..16].iter_mut().zip(chunks) {
        *slot = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(delta);
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut state = SHA_IV;
    let (full_blocks, rem) = data.as_chunks::<64>();
    for block in full_blocks {
        sha_compress(&mut state, block);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_bits = (data.len() as u64).wrapping_mul(8);
    let pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&total_bits.to_be_bytes());
    let first: [u8; 64] = pad[..64].try_into().unwrap_or([0; 64]);
    sha_compress(&mut state, &first);
    if pad_len == 128 {
        let second: [u8; 64] = pad[64..128].try_into().unwrap_or([0; 64]);
        sha_compress(&mut state, &second);
    }
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

pub(crate) fn contains_unredacted_secret(text: &str) -> bool {
    if text.contains("CANARY_") || text.contains("SECRET_") || text.contains("BEARER ") {
        return true;
    }
    if let Some(begin_pos) = text.find("-----BEGIN ")
        && text[begin_pos..].contains("PRIVATE KEY-----")
    {
        return true;
    }
    let bytes = text.as_bytes();
    let needle = b"bearer";
    let mut i = 0usize;
    while i + needle.len() + 1 < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let sep = bytes[i + needle.len()];
            if sep == b' ' || sep == b'\t' {
                let mut j = i + needle.len() + 1;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_manifest_scalar(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

// ---------------------------------------------------------------------------
// `fos-z8o`: Three-step race discovery & delta-debugging shrink (10k -> 3)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    NoOp { pad_id: u32 },
    ValidateHeader { max_len: u32 },
    HostileMutateHeader { new_len: u32 },
    RefetchAndCopy,
    UnrelatedFault { code: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduleEvent {
    pub actor: u8,
    pub kind: EventKind,
}

impl ScheduleEvent {
    pub fn to_line(self) -> String {
        match self.kind {
            EventKind::NoOp { pad_id } => format!("{}:noop:{pad_id}", self.actor),
            EventKind::ValidateHeader { max_len } => {
                format!("{}:validate_header:{max_len}", self.actor)
            }
            EventKind::HostileMutateHeader { new_len } => {
                format!("{}:hostile_mutate:{new_len}", self.actor)
            }
            EventKind::RefetchAndCopy => format!("{}:refetch_copy", self.actor),
            EventKind::UnrelatedFault { code } => format!("{}:unrelated_fault:{code}", self.actor),
        }
    }

    pub fn from_line(line: &str) -> Result<Self, String> {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 2 {
            return Err(format!("malformed schedule line `{line}`"));
        }
        let actor: u8 = parts[0]
            .parse()
            .map_err(|_| format!("invalid actor in `{line}`"))?;
        let kind = match parts[1] {
            "noop" if parts.len() == 3 => EventKind::NoOp {
                pad_id: parts[2]
                    .parse()
                    .map_err(|_| format!("invalid pad_id in `{line}`"))?,
            },
            "validate_header" if parts.len() == 3 => EventKind::ValidateHeader {
                max_len: parts[2]
                    .parse()
                    .map_err(|_| format!("invalid max_len in `{line}`"))?,
            },
            "hostile_mutate" if parts.len() == 3 => EventKind::HostileMutateHeader {
                new_len: parts[2]
                    .parse()
                    .map_err(|_| format!("invalid new_len in `{line}`"))?,
            },
            "refetch_copy" if parts.len() == 2 => EventKind::RefetchAndCopy,
            "unrelated_fault" if parts.len() == 3 => EventKind::UnrelatedFault {
                code: parts[2]
                    .parse()
                    .map_err(|_| format!("invalid fault code in `{line}`"))?,
            },
            _ => return Err(format!("unknown schedule event `{line}`")),
        };
        Ok(Self { actor, kind })
    }
}

pub fn serialize_schedule(events: &[ScheduleEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        out.push_str(&ev.to_line());
        out.push('\n');
    }
    out
}

pub fn parse_schedule(text: &str) -> Result<Vec<ScheduleEvent>, String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        out.push(ScheduleEvent::from_line(line)?);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaceOracleVerdict {
    Clean,
    Failed {
        oracle: &'static str,
        transition: &'static str,
        first_bad_step: usize,
        exit_code: i32,
    },
}

/// Independent TOCTOU / double-fetch race oracle over a recorded schedule (`fos-z8o`).
pub fn evaluate_schedule(events: &[ScheduleEvent]) -> RaceOracleVerdict {
    let mut header_len: u32 = 4;
    let mut validated_bound: Option<u32> = None;
    let mut mutated_after_validation = false;

    for (idx, ev) in events.iter().enumerate() {
        match ev.kind {
            EventKind::NoOp { .. } => {}
            EventKind::ValidateHeader { max_len } => {
                validated_bound = (header_len <= max_len).then_some(max_len);
                mutated_after_validation = false;
            }
            EventKind::HostileMutateHeader { new_len } => {
                header_len = new_len;
                if validated_bound.is_some() {
                    mutated_after_validation = true;
                }
            }
            EventKind::RefetchAndCopy => {
                if let Some(bound) = validated_bound
                    && mutated_after_validation
                    && header_len > bound
                {
                    return RaceOracleVerdict::Failed {
                        oracle: "double_fetch_length_oracle_v1",
                        transition: "DoubleFetchLengthOverflow",
                        first_bad_step: idx,
                        exit_code: 1,
                    };
                }
            }
            EventKind::UnrelatedFault { .. } => {
                return RaceOracleVerdict::Failed {
                    oracle: "unrelated_sentinel_oracle_v1",
                    transition: "UnrelatedSentinelFault",
                    first_bad_step: idx,
                    exit_code: 1,
                };
            }
        }
    }
    RaceOracleVerdict::Clean
}

/// Discover the three-step race using `fos_lab::cpu::dpor::compare_bounded_preemptions`,
/// proving bound 0 misses the race while bound 1 discovers witness `[0, 1, 0]` (`fos-z8o`).
pub fn discover_three_step_race_witness() -> Result<Vec<usize>, String> {
    let step = |actor, mode, write_byte| StepSpec {
        actor,
        object: 9,
        incarnation: 1,
        start: 0,
        len: 1,
        mode,
        ordering: if mode == AccessMode::Write {
            OrderingKind::Release
        } else {
            OrderingKind::Acquire
        },
        write_byte,
    };
    let actor0 = [
        step(0, AccessMode::Read, None),
        step(0, AccessMode::Read, None),
    ];
    let actor1 = [step(1, AccessMode::Write, Some(32))];
    let bound0 = compare_bounded_preemptions(&actor0, &actor1, &[4], 0)?;
    if bound0.missing().is_empty() {
        return Err("bound 0 unexpectedly reached preempted double-fetch history".into());
    }
    let bound1 = compare_bounded_preemptions(&actor0, &actor1, &[4], 1)?;
    if !bound1.missing().is_empty() {
        return Err("bound 1 failed to find the three-step race".into());
    }
    bound1
        .schedules
        .into_iter()
        .find(|s| s == &[0, 1, 0])
        .ok_or_else(|| "expected three-step witness [0, 1, 0]".into())
}

/// Build the reference 3-step race padded with `padding_steps` independent steps (`fos-z8o`).
pub fn build_padded_three_step_race(padding_steps: usize) -> Vec<ScheduleEvent> {
    let mut events = Vec::with_capacity(padding_steps.saturating_add(3));
    let p1 = padding_steps / 4;
    let p2 = padding_steps / 2;
    let p3 = (padding_steps / 4) * 3 + ((padding_steps % 4) * 3) / 4;
    for i in 0..padding_steps {
        if i == p1 {
            events.push(ScheduleEvent {
                actor: 0,
                kind: EventKind::ValidateHeader { max_len: 8 },
            });
        }
        if i == p2 {
            events.push(ScheduleEvent {
                actor: 1,
                kind: EventKind::HostileMutateHeader { new_len: 32 },
            });
        }
        if i == p3 {
            events.push(ScheduleEvent {
                actor: 0,
                kind: EventKind::RefetchAndCopy,
            });
        }
        events.push(ScheduleEvent {
            actor: (i % 2) as u8,
            kind: EventKind::NoOp { pad_id: i as u32 },
        });
    }
    if padding_steps == 0 {
        events.push(ScheduleEvent {
            actor: 0,
            kind: EventKind::ValidateHeader { max_len: 8 },
        });
        events.push(ScheduleEvent {
            actor: 1,
            kind: EventKind::HostileMutateHeader { new_len: 32 },
        });
        events.push(ScheduleEvent {
            actor: 0,
            kind: EventKind::RefetchAndCopy,
        });
    }
    events
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrinkResult {
    pub original_len: usize,
    pub minimized_len: usize,
    pub oracle_evaluations: usize,
    pub oracle: &'static str,
    pub transition: &'static str,
    pub minimized: Vec<ScheduleEvent>,
}

/// Generic Zeller ddmin over a slice, preserving exact predicate match (`pred(&candidate)`).
fn ddmin<T: Clone>(items: &[T], mut pred: impl FnMut(&[T]) -> bool) -> (Vec<T>, usize) {
    let mut current = items.to_vec();
    let mut n = 2usize;
    let mut evals = 0usize;

    while current.len() >= 2 {
        let len = current.len();
        let chunk_size = len.div_ceil(n);
        let mut reduced = false;

        // Pass 1: try each chunk alone (rapidly collapses large paddings in O(log N)).
        let mut start = 0;
        while start < len {
            let end = (start + chunk_size).min(len);
            let sub = &current[start..end];
            if sub.len() < len {
                evals += 1;
                if pred(sub) {
                    current = sub.to_vec();
                    n = 2;
                    reduced = true;
                    break;
                }
            }
            start = end;
        }
        if reduced {
            continue;
        }

        // Pass 2: try removing each chunk (complements).
        let mut start = 0;
        while start < len {
            let end = (start + chunk_size).min(len);
            let mut comp = Vec::with_capacity(len - (end - start));
            comp.extend_from_slice(&current[..start]);
            comp.extend_from_slice(&current[end..]);
            if !comp.is_empty() && comp.len() < len {
                evals += 1;
                if pred(&comp) {
                    current = comp;
                    n = (n - 1).max(2);
                    reduced = true;
                    break;
                }
            }
            start = end;
        }
        if reduced {
            continue;
        }

        if n >= len {
            break;
        }
        n = (n * 2).min(len);
    }

    (current, evals)
}

/// Shrink a failing schedule while requiring the EXACT SAME violated transition (`fos-z8o`).
/// Rejects both clean candidates and unrelated failures that merely share exit code 1.
pub fn shrink_schedule_preserving_transition(
    events: &[ScheduleEvent],
) -> Result<ShrinkResult, String> {
    let baseline = evaluate_schedule(events);
    let RaceOracleVerdict::Failed {
        oracle, transition, ..
    } = baseline
    else {
        return Err("cannot shrink a non-failing schedule".into());
    };

    let (minimized, oracle_evaluations) = ddmin(events, |cand| {
        matches!(
            evaluate_schedule(cand),
            RaceOracleVerdict::Failed {
                oracle: cand_oracle,
                transition: cand_transition,
                ..
            } if cand_oracle == oracle && cand_transition == transition
        )
    });

    // Final independent verification from clean fixture.
    match evaluate_schedule(&minimized) {
        RaceOracleVerdict::Failed {
            oracle: f_oracle,
            transition: f_transition,
            ..
        } if f_oracle == oracle && f_transition == transition => Ok(ShrinkResult {
            original_len: events.len(),
            minimized_len: minimized.len(),
            oracle_evaluations,
            oracle,
            transition,
            minimized,
        }),
        other => Err(format!(
            "minimized schedule failed final transition check: expected {transition}, got {other:?}"
        )),
    }
}

// ---------------------------------------------------------------------------
// `fos-4yc`: Crashpack v1 provenance serialization, verification & replay
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashpackEmbedding {
    Simulated,
    SimulatedNegativeFixture,
    Native,
}

impl CrashpackEmbedding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "Simulated",
            Self::SimulatedNegativeFixture => "SimulatedNegativeFixture",
            Self::Native => "Native",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "Simulated" => Ok(Self::Simulated),
            "SimulatedNegativeFixture" => Ok(Self::SimulatedNegativeFixture),
            "Native" => Ok(Self::Native),
            other => Err(format!("unknown embedding `{other}`")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashpackManifest {
    pub schema: u32,
    pub embedding: CrashpackEmbedding,
    pub build_id: String,
    pub seed: u64,
    pub oracle_fired: String,
    pub first_bad_transition: String,
    pub replayable: bool,
    pub config_sha256: String,
    pub schedule_sha256: String,
    pub fault_plan_sha256: String,
    pub trace_sha256: String,
}

impl CrashpackManifest {
    pub fn to_canonical_text(&self) -> String {
        format!(
            "schema={}\nembedding={}\nbuild_id={}\nseed={}\noracle_fired={}\nfirst_bad_transition={}\nreplayable={}\nconfig_sha256={}\nschedule_sha256={}\nfault_plan_sha256={}\ntrace_sha256={}\n",
            self.schema,
            self.embedding.as_str(),
            self.build_id,
            self.seed,
            self.oracle_fired,
            self.first_bad_transition,
            self.replayable,
            self.config_sha256,
            self.schedule_sha256,
            self.fault_plan_sha256,
            self.trace_sha256,
        )
    }

    pub fn from_canonical_text(text: &str) -> Result<Self, String> {
        if text.contains('\r') {
            return Err("manifest contains CR; expected LF-only canonical text".into());
        }
        let mut kv = BTreeMap::new();
        for (idx, raw) in text.lines().enumerate() {
            if raw.is_empty() {
                continue;
            }
            if raw.trim() != raw {
                return Err(format!(
                    "manifest line {}: unexpected leading or trailing whitespace",
                    idx + 1
                ));
            }
            let (k, v) = raw
                .split_once('=')
                .ok_or_else(|| format!("manifest line {}: expected key=value", idx + 1))?;
            if kv.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("manifest line {}: duplicate key `{k}`", idx + 1));
            }
        }
        let mut get = |k: &str| -> Result<String, String> {
            kv.remove(k)
                .ok_or_else(|| format!("missing manifest key `{k}`"))
        };
        let schema: u32 = get("schema")?.parse().map_err(|_| "invalid schema")?;
        if schema != 1 {
            return Err(format!("unsupported crashpack schema {schema}"));
        }
        let embedding = CrashpackEmbedding::parse(&get("embedding")?)?;
        let build_id = get("build_id")?;
        let seed: u64 = get("seed")?.parse().map_err(|_| "invalid seed")?;
        let oracle_fired = get("oracle_fired")?;
        let first_bad_transition = get("first_bad_transition")?;
        let replayable: bool = get("replayable")?
            .parse()
            .map_err(|_| "invalid replayable flag")?;
        let config_sha256 = get("config_sha256")?;
        let schedule_sha256 = get("schedule_sha256")?;
        let fault_plan_sha256 = get("fault_plan_sha256")?;
        let trace_sha256 = get("trace_sha256")?;
        if let Some((extra, _)) = kv.into_iter().next() {
            return Err(format!("unknown manifest key `{extra}`"));
        }
        for (name, val) in [
            ("build_id", build_id.as_str()),
            ("oracle_fired", oracle_fired.as_str()),
            ("first_bad_transition", first_bad_transition.as_str()),
        ] {
            if !is_valid_manifest_scalar(val) {
                return Err(format!("invalid manifest field `{name}`"));
            }
        }
        for (name, digest) in [
            ("config_sha256", config_sha256.as_str()),
            ("schedule_sha256", schedule_sha256.as_str()),
            ("fault_plan_sha256", fault_plan_sha256.as_str()),
            ("trace_sha256", trace_sha256.as_str()),
        ] {
            if !is_hex_64(digest) {
                return Err(format!("invalid sha256 for `{name}`"));
            }
        }
        if embedding != CrashpackEmbedding::Native
            && replayable != (embedding == CrashpackEmbedding::Simulated)
        {
            return Err(format!(
                "manifest replayable={replayable} contradicts embedding={}",
                embedding.as_str()
            ));
        }
        Ok(Self {
            schema,
            embedding,
            build_id,
            seed,
            oracle_fired,
            first_bad_transition,
            replayable,
            config_sha256,
            schedule_sha256,
            fault_plan_sha256,
            trace_sha256,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashpackError {
    Io(String),
    MalformedManifest(String),
    UnredactedSecret {
        file: &'static str,
    },
    DigestMismatch {
        file: &'static str,
        expected: String,
        observed: String,
    },
    UnverifiedNativeProvenance,
    NonReplayableFixture,
    NativeNotReplayable,
    ReplayMismatch {
        expected: String,
        observed: String,
    },
}

impl CrashpackError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "IO_ERROR",
            Self::MalformedManifest(_) => "MALFORMED_MANIFEST",
            Self::UnredactedSecret { .. } => "UNREDACTED_SECRET",
            Self::DigestMismatch { .. } => "PROVENANCE_DIGEST_MISMATCH",
            Self::UnverifiedNativeProvenance => "UNVERIFIED_NATIVE_PROVENANCE",
            Self::NonReplayableFixture => "NON_REPLAYABLE_FIXTURE_NOT_REPLAYABLE",
            Self::NativeNotReplayable => "NATIVE_CRASHPACK_NOT_REPLAYABLE",
            Self::ReplayMismatch { .. } => "REPLAY_MISMATCH",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Io(m) | Self::MalformedManifest(m) => m.clone(),
            Self::UnredactedSecret { file } => format!("unredacted secret detected in {file}"),
            Self::DigestMismatch {
                file,
                expected,
                observed,
            } => format!(
                "digest mismatch before execution in {file}: expected={expected} observed={observed}"
            ),
            Self::UnverifiedNativeProvenance => {
                "refused to grant or accept Native provenance without verified QEMU/hardware capture provenance"
                    .to_string()
            }
            Self::NonReplayableFixture => {
                "simulated negative non-replayable fixture carries trace placeholder, not a replayable schedule or Native provenance"
                    .to_string()
            }
            Self::NativeNotReplayable => {
                "native crashpack carries trace ring and state dump, not a replayable schedule"
                    .to_string()
            }
            Self::ReplayMismatch { expected, observed } => {
                format!("replay mismatch: expected={expected} observed={observed}")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCrashpack {
    pub manifest: CrashpackManifest,
    pub manifest_sha256: String,
    pub config: String,
    pub schedule_text: String,
    pub fault_plan: String,
    pub trace: String,
}

#[derive(Clone, Copy, Debug)]
pub struct CrashpackSpec<'a> {
    pub embedding: CrashpackEmbedding,
    pub build_id: &'a str,
    pub seed: u64,
    pub oracle_fired: &'a str,
    pub first_bad_transition: &'a str,
    pub config: &'a str,
    pub schedule_text: &'a str,
    pub fault_plan: &'a str,
    pub trace: &'a str,
}

pub fn write_crashpack(
    dir: &Path,
    spec: &CrashpackSpec<'_>,
) -> Result<CrashpackManifest, CrashpackError> {
    if spec.embedding == CrashpackEmbedding::Native {
        return Err(CrashpackError::UnverifiedNativeProvenance);
    }
    for (name, val) in [
        ("build_id", spec.build_id),
        ("oracle_fired", spec.oracle_fired),
        ("first_bad_transition", spec.first_bad_transition),
    ] {
        if !is_valid_manifest_scalar(val) {
            return Err(CrashpackError::MalformedManifest(format!(
                "invalid manifest field `{name}`"
            )));
        }
    }
    for (name, body) in [
        ("config.txt", spec.config),
        ("schedule.txt", spec.schedule_text),
        ("fault_plan.txt", spec.fault_plan),
        ("trace.txt", spec.trace),
    ] {
        if contains_unredacted_secret(body) {
            return Err(CrashpackError::UnredactedSecret { file: name });
        }
    }
    let manifest = CrashpackManifest {
        schema: 1,
        embedding: spec.embedding,
        build_id: spec.build_id.to_string(),
        seed: spec.seed,
        oracle_fired: spec.oracle_fired.to_string(),
        first_bad_transition: spec.first_bad_transition.to_string(),
        replayable: spec.embedding == CrashpackEmbedding::Simulated,
        config_sha256: sha256_hex(spec.config.as_bytes()),
        schedule_sha256: sha256_hex(spec.schedule_text.as_bytes()),
        fault_plan_sha256: sha256_hex(spec.fault_plan.as_bytes()),
        trace_sha256: sha256_hex(spec.trace.as_bytes()),
    };
    let manifest_text = manifest.to_canonical_text();
    if contains_unredacted_secret(&manifest_text) {
        return Err(CrashpackError::UnredactedSecret {
            file: "manifest.txt",
        });
    }
    fs::create_dir_all(dir).map_err(|e| CrashpackError::Io(e.to_string()))?;
    fs::write(dir.join("config.txt"), spec.config)
        .map_err(|e| CrashpackError::Io(e.to_string()))?;
    fs::write(dir.join("schedule.txt"), spec.schedule_text)
        .map_err(|e| CrashpackError::Io(e.to_string()))?;
    fs::write(dir.join("fault_plan.txt"), spec.fault_plan)
        .map_err(|e| CrashpackError::Io(e.to_string()))?;
    fs::write(dir.join("trace.txt"), spec.trace).map_err(|e| CrashpackError::Io(e.to_string()))?;
    fs::write(dir.join("manifest.txt"), manifest_text)
        .map_err(|e| CrashpackError::Io(e.to_string()))?;
    Ok(manifest)
}

/// Verify ALL crashpack provenance digests and redaction strictly BEFORE any execution (`fos-4yc`).
pub fn verify_crashpack_before_exec(dir: &Path) -> Result<VerifiedCrashpack, CrashpackError> {
    let manifest_bytes = fs::read(dir.join("manifest.txt"))
        .map_err(|e| CrashpackError::Io(format!("manifest.txt: {e}")))?;
    if contains_unredacted_secret(&String::from_utf8_lossy(&manifest_bytes)) {
        return Err(CrashpackError::UnredactedSecret {
            file: "manifest.txt",
        });
    }
    let manifest_raw = String::from_utf8(manifest_bytes).map_err(|_| {
        CrashpackError::MalformedManifest("manifest.txt: invalid UTF-8".to_string())
    })?;
    let manifest = CrashpackManifest::from_canonical_text(&manifest_raw)
        .map_err(CrashpackError::MalformedManifest)?;
    if manifest.embedding == CrashpackEmbedding::Native {
        return Err(CrashpackError::UnverifiedNativeProvenance);
    }

    let read_and_check = |file: &'static str, expected: &str| -> Result<String, CrashpackError> {
        let raw =
            fs::read(dir.join(file)).map_err(|e| CrashpackError::Io(format!("{file}: {e}")))?;
        if contains_unredacted_secret(&String::from_utf8_lossy(&raw)) {
            return Err(CrashpackError::UnredactedSecret { file });
        }
        let observed = sha256_hex(&raw);
        if !ct_eq_bytes(observed.as_bytes(), expected.as_bytes()) {
            return Err(CrashpackError::DigestMismatch {
                file,
                expected: expected.to_string(),
                observed,
            });
        }
        String::from_utf8(raw)
            .map_err(|_| CrashpackError::MalformedManifest(format!("{file}: invalid UTF-8")))
    };

    let config = read_and_check("config.txt", &manifest.config_sha256)?;
    let schedule_text = read_and_check("schedule.txt", &manifest.schedule_sha256)?;
    let fault_plan = read_and_check("fault_plan.txt", &manifest.fault_plan_sha256)?;
    let trace = read_and_check("trace.txt", &manifest.trace_sha256)?;

    Ok(VerifiedCrashpack {
        manifest_sha256: sha256_hex(manifest_raw.as_bytes()),
        manifest,
        config,
        schedule_text,
        fault_plan,
        trace,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashpackReplayResult {
    pub manifest_sha256: String,
    pub schedule_len: usize,
    pub executed_steps: usize,
    pub oracle: &'static str,
    pub transition: &'static str,
    pub first_bad_step: usize,
}

/// Verify provenance first (0 executed steps on any digest mismatch!) then replay schedule (`fos-4yc`).
pub fn replay_crashpack(dir: &Path) -> Result<CrashpackReplayResult, CrashpackError> {
    let verified = verify_crashpack_before_exec(dir)?;
    if verified.manifest.embedding == CrashpackEmbedding::SimulatedNegativeFixture {
        return Err(CrashpackError::NonReplayableFixture);
    }
    if verified.manifest.embedding != CrashpackEmbedding::Simulated || !verified.manifest.replayable
    {
        return Err(CrashpackError::NativeNotReplayable);
    }
    let events =
        parse_schedule(&verified.schedule_text).map_err(CrashpackError::MalformedManifest)?;
    match evaluate_schedule(&events) {
        RaceOracleVerdict::Failed {
            oracle,
            transition,
            first_bad_step,
            ..
        } => {
            if oracle != verified.manifest.oracle_fired
                || transition != verified.manifest.first_bad_transition
            {
                return Err(CrashpackError::ReplayMismatch {
                    expected: format!(
                        "{}:{}",
                        verified.manifest.oracle_fired, verified.manifest.first_bad_transition
                    ),
                    observed: format!("{oracle}:{transition}"),
                });
            }
            Ok(CrashpackReplayResult {
                manifest_sha256: verified.manifest_sha256,
                schedule_len: events.len(),
                executed_steps: first_bad_step + 1,
                oracle,
                transition,
                first_bad_step,
            })
        }
        RaceOracleVerdict::Clean => Err(CrashpackError::ReplayMismatch {
            expected: verified.manifest.first_bad_transition,
            observed: "Clean".to_string(),
        }),
    }
}

/// Verify provenance of `in_dir`, shrink its schedule preserving exact failing transition,
/// write a new verified crashpack to `out_dir`, and confirm `out_dir` replays cleanly (`fos-z8o` + `fos-4yc`).
pub fn shrink_crashpack(in_dir: &Path, out_dir: &Path) -> Result<ShrinkResult, CrashpackError> {
    let verified = verify_crashpack_before_exec(in_dir)?;
    let normalize_missing = |path: &Path| -> Option<PathBuf> {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(path)
        };
        let mut out = PathBuf::new();
        for comp in abs.components() {
            match comp {
                Component::Prefix(p) => out.push(p.as_os_str()),
                Component::RootDir => out.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(seg) => out.push(seg),
            }
        }
        fs::canonicalize(&out).ok().or(Some(out))
    };
    let canonical_in = fs::canonicalize(in_dir).ok();
    let canonical_out = fs::canonicalize(out_dir)
        .ok()
        .or_else(|| normalize_missing(out_dir));
    let same_dir =
        in_dir == out_dir || matches!((canonical_in, canonical_out), (Some(a), Some(b)) if a == b);
    if same_dir {
        return Err(CrashpackError::Io(
            "shrink_crashpack refuses to overwrite input directory in place".to_string(),
        ));
    }
    if verified.manifest.embedding == CrashpackEmbedding::SimulatedNegativeFixture {
        return Err(CrashpackError::NonReplayableFixture);
    }
    if verified.manifest.embedding != CrashpackEmbedding::Simulated || !verified.manifest.replayable
    {
        return Err(CrashpackError::NativeNotReplayable);
    }
    let events =
        parse_schedule(&verified.schedule_text).map_err(CrashpackError::MalformedManifest)?;
    // Verify the unshrunk schedule actually reproduces the manifest's exact failure BEFORE
    // running ddmin so Clean or mismatched schedules fail fast with `ReplayMismatch`.
    match evaluate_schedule(&events) {
        RaceOracleVerdict::Failed {
            oracle, transition, ..
        } => {
            if oracle != verified.manifest.oracle_fired {
                return Err(CrashpackError::ReplayMismatch {
                    expected: verified.manifest.oracle_fired,
                    observed: oracle.to_string(),
                });
            }
            if transition != verified.manifest.first_bad_transition {
                return Err(CrashpackError::ReplayMismatch {
                    expected: verified.manifest.first_bad_transition,
                    observed: transition.to_string(),
                });
            }
        }
        RaceOracleVerdict::Clean => {
            return Err(CrashpackError::ReplayMismatch {
                expected: verified.manifest.first_bad_transition,
                observed: "Clean".to_string(),
            });
        }
    }
    let shrunk = shrink_schedule_preserving_transition(&events)
        .map_err(CrashpackError::MalformedManifest)?;
    if shrunk.oracle != verified.manifest.oracle_fired {
        return Err(CrashpackError::ReplayMismatch {
            expected: verified.manifest.oracle_fired,
            observed: shrunk.oracle.to_string(),
        });
    }
    if shrunk.transition != verified.manifest.first_bad_transition {
        return Err(CrashpackError::ReplayMismatch {
            expected: verified.manifest.first_bad_transition,
            observed: shrunk.transition.to_string(),
        });
    }
    let min_schedule_text = serialize_schedule(&shrunk.minimized);
    let min_trace = format!(
        "shrunk_from={} minimized_len={} oracle={} transition={}\n",
        shrunk.original_len, shrunk.minimized_len, shrunk.oracle, shrunk.transition
    );
    write_crashpack(
        out_dir,
        &CrashpackSpec {
            embedding: CrashpackEmbedding::Simulated,
            build_id: &verified.manifest.build_id,
            seed: verified.manifest.seed,
            oracle_fired: shrunk.oracle,
            first_bad_transition: shrunk.transition,
            config: &verified.config,
            schedule_text: &min_schedule_text,
            fault_plan: &verified.fault_plan,
            trace: &min_trace,
        },
    )?;
    // Verify the minimized crashpack replays cleanly from scratch!
    let _ = replay_crashpack(out_dir)?;
    Ok(shrunk)
}

// ---------------------------------------------------------------------------
// `fos-ngq`: Dual-ISA executable replay reduction & replay-gap reporting
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecInputEvent {
    BootMarker { stage: String },
    BoundaryIrq { tick: u64, vector: u8 },
    MmioRead { dev: String },
    UnrelatedFault { code: String },
    PhysicalSmpUnmodeled { core_a: u8, core_b: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecReplayCapture {
    pub arch: String,
    pub qemu_pin: String,
    pub machine: String,
    pub firmware_sha256: String,
    pub image_sha256: String,
    pub checkpoint_seq: usize,
    pub oracle_version: String,
    pub oracle_coverage_limit: String,
    pub inputs: Vec<ExecInputEvent>,
}

impl ExecReplayCapture {
    pub fn digest(&self) -> String {
        fn push_field(buf: &mut String, val: &str) {
            buf.push_str(&format!("{}:{}|", val.len(), val));
        }
        let mut raw = String::new();
        push_field(&mut raw, &self.arch);
        push_field(&mut raw, &self.qemu_pin);
        push_field(&mut raw, &self.machine);
        push_field(&mut raw, &self.firmware_sha256);
        push_field(&mut raw, &self.image_sha256);
        let seq = self.checkpoint_seq.to_string();
        push_field(&mut raw, &seq);
        push_field(&mut raw, &self.oracle_version);
        push_field(&mut raw, &self.oracle_coverage_limit);
        for ev in &self.inputs {
            let rendered = format!("{ev:?}");
            push_field(&mut raw, &rendered);
        }
        sha256_hex(raw.as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecOracleVerdict {
    Passed,
    Failed {
        exit_code: i32,
        violated_transition: String,
        first_bad_index: usize,
    },
}

/// Independent boot-protocol marker-order oracle matching LAB.06 (`loader -> paging -> ready`).
pub fn judge_exec_replay(arch: &str, inputs: &[ExecInputEvent]) -> ExecOracleVerdict {
    judge_exec_replay_from(arch, inputs, false, false, false)
}

fn judge_exec_replay_from(
    arch: &str,
    inputs: &[ExecInputEvent],
    mut saw_loader: bool,
    mut saw_paging: bool,
    mut saw_ready: bool,
) -> ExecOracleVerdict {
    if arch != "x86_64" && arch != "aarch64" {
        return ExecOracleVerdict::Failed {
            exit_code: 1,
            violated_transition: format!("UnsupportedArch:{arch}"),
            first_bad_index: 0,
        };
    }
    for (idx, ev) in inputs.iter().enumerate() {
        match ev {
            ExecInputEvent::BootMarker { stage } => match stage.as_str() {
                "loader" => {
                    if saw_loader {
                        return ExecOracleVerdict::Failed {
                            exit_code: 1,
                            violated_transition: format!(
                                "BootOrderViolation:{arch}:duplicate_loader"
                            ),
                            first_bad_index: idx,
                        };
                    }
                    saw_loader = true;
                }
                "paging" => {
                    if !saw_loader {
                        return ExecOracleVerdict::Failed {
                            exit_code: 1,
                            violated_transition: format!(
                                "BootOrderViolation:{arch}:paging_before_loader"
                            ),
                            first_bad_index: idx,
                        };
                    }
                    if saw_paging {
                        return ExecOracleVerdict::Failed {
                            exit_code: 1,
                            violated_transition: format!(
                                "BootOrderViolation:{arch}:duplicate_paging"
                            ),
                            first_bad_index: idx,
                        };
                    }
                    saw_paging = true;
                }
                "ready" => {
                    if !saw_paging {
                        return ExecOracleVerdict::Failed {
                            exit_code: 1,
                            violated_transition: format!(
                                "BootOrderViolation:{arch}:ready_before_paging"
                            ),
                            first_bad_index: idx,
                        };
                    }
                    if saw_ready {
                        return ExecOracleVerdict::Failed {
                            exit_code: 1,
                            violated_transition: format!(
                                "BootOrderViolation:{arch}:duplicate_ready"
                            ),
                            first_bad_index: idx,
                        };
                    }
                    saw_ready = true;
                }
                other => {
                    return ExecOracleVerdict::Failed {
                        exit_code: 1,
                        violated_transition: format!("UnknownBootStage:{arch}:{other}"),
                        first_bad_index: idx,
                    };
                }
            },
            ExecInputEvent::UnrelatedFault { code } => {
                // Deliberately returns the SAME exit code 1 with a DIFFERENT violated transition!
                return ExecOracleVerdict::Failed {
                    exit_code: 1,
                    violated_transition: format!("UnrelatedFault:{arch}:{code}"),
                    first_bad_index: idx,
                };
            }
            ExecInputEvent::PhysicalSmpUnmodeled { core_a, core_b } => {
                return ExecOracleVerdict::Failed {
                    exit_code: 1,
                    violated_transition: format!("PhysicalSmpRace:{arch}:cores_{core_a}_{core_b}"),
                    first_bad_index: idx,
                };
            }
            ExecInputEvent::BoundaryIrq { .. } | ExecInputEvent::MmioRead { .. } => {}
        }
    }
    if !saw_loader {
        return ExecOracleVerdict::Failed {
            exit_code: 1,
            violated_transition: format!("IncompleteBoot:{arch}:missing_loader"),
            first_bad_index: inputs.len(),
        };
    }
    if !saw_paging {
        return ExecOracleVerdict::Failed {
            exit_code: 1,
            violated_transition: format!("IncompleteBoot:{arch}:missing_paging"),
            first_bad_index: inputs.len(),
        };
    }
    if !saw_ready {
        return ExecOracleVerdict::Failed {
            exit_code: 1,
            violated_transition: format!("IncompleteBoot:{arch}:missing_ready"),
            first_bad_index: inputs.len(),
        };
    }
    ExecOracleVerdict::Passed
}

/// Build the G1 dual-ISA seeded boot protocol ordering error capture (`fos-ngq`, §29.2).
pub fn seeded_boot_order_capture(arch: &str, include_unrelated_decoy: bool) -> ExecReplayCapture {
    let mut inputs = vec![
        ExecInputEvent::BoundaryIrq {
            tick: 1,
            vector: 0x20,
        },
        ExecInputEvent::BootMarker {
            stage: "loader".to_string(),
        },
        ExecInputEvent::MmioRead {
            dev: "uart0".to_string(),
        },
        ExecInputEvent::BoundaryIrq {
            tick: 4,
            vector: 0x21,
        },
        ExecInputEvent::MmioRead {
            dev: "virtio-blk0".to_string(),
        },
        // Seeded boot protocol ordering error: `ready` emitted BEFORE `paging`!
        ExecInputEvent::BootMarker {
            stage: "ready".to_string(),
        },
        ExecInputEvent::BootMarker {
            stage: "paging".to_string(),
        },
        ExecInputEvent::BoundaryIrq {
            tick: 9,
            vector: 0x22,
        },
    ];
    if include_unrelated_decoy {
        inputs.push(ExecInputEvent::UnrelatedFault {
            code: "sentinel_same_exit_code".to_string(),
        });
    }
    ExecReplayCapture {
        arch: arch.to_string(),
        qemu_pin: "qemu-system-9.1-tcg-icount".to_string(),
        machine: if arch == "aarch64" {
            "virt,gic-version=3".to_string()
        } else {
            "q35".to_string()
        },
        firmware_sha256: sha256_hex(format!("edk2-{arch}-pinned").as_bytes()),
        image_sha256: sha256_hex(format!("fos-boot-{arch}-seed-order-err").as_bytes()),
        checkpoint_seq: 2,
        oracle_version: "lab06-marker-order-oracle-v1".to_string(),
        oracle_coverage_limit: "single-vcpu-tcg-icount;excludes-physical-smp-timing".to_string(),
        inputs,
    }
}

/// Build a capture representing an unmodeled physical SMP race so `reduce_executable_replay`
/// preserves the original capture AND reports an explicit `replay_gap` (`fos-ngq`).
pub fn unmodeled_smp_capture(arch: &str) -> ExecReplayCapture {
    ExecReplayCapture {
        arch: arch.to_string(),
        qemu_pin: "baremetal-reference-smp".to_string(),
        machine: format!("native-{arch}"),
        firmware_sha256: sha256_hex(format!("native-fw-{arch}").as_bytes()),
        image_sha256: sha256_hex(format!("native-img-{arch}").as_bytes()),
        checkpoint_seq: 1,
        oracle_version: "lab06-marker-order-oracle-v1".to_string(),
        oracle_coverage_limit: "single-vcpu-tcg-icount;excludes-physical-smp-timing".to_string(),
        inputs: vec![
            ExecInputEvent::BootMarker {
                stage: "loader".to_string(),
            },
            ExecInputEvent::PhysicalSmpUnmodeled {
                core_a: 0,
                core_b: 7,
            },
        ],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecReductionReport {
    pub arch: String,
    pub original_capture_sha256: String,
    pub original_len: usize,
    pub minimized_len: usize,
    pub reproduced_twice: bool,
    pub checkpoint_reproduced: bool,
    pub violated_transition: String,
    pub rejected_unrelated_same_exit_code: bool,
    pub oracle_version: String,
    pub oracle_coverage_limit: String,
    pub lab_regression_extracted: bool,
    pub replay_gap: Option<String>,
    pub minimized_inputs: Vec<ExecInputEvent>,
}

/// Reproduce an executable capture twice (cold + checkpoint), reduce via ddmin requiring
/// exact violated-transition equality (rejecting unrelated same-exit-code failures), and
/// either extract a lab regression or report an explicit `replay_gap` (`fos-ngq`).
pub fn reduce_executable_replay(
    capture: &ExecReplayCapture,
) -> Result<ExecReductionReport, String> {
    if capture.arch != "x86_64" && capture.arch != "aarch64" {
        return Err(format!(
            "unsupported architecture `{}` (expected x86_64 or aarch64)",
            capture.arch
        ));
    }
    let original_capture_sha256 = capture.digest();
    let run1 = judge_exec_replay(&capture.arch, &capture.inputs);
    let run2 = judge_exec_replay(&capture.arch, &capture.inputs);
    if run1 != run2 {
        return Err("original capture did not reproduce identically twice".into());
    }
    let ExecOracleVerdict::Failed {
        exit_code: target_exit,
        violated_transition: target_transition,
        first_bad_index,
    } = run1
    else {
        return Err("capture did not fail; nothing to reduce".into());
    };

    // Checkpoint reproduction: replay suffix strictly from `checkpoint_seq` while carrying
    // the pre-checkpoint marker state. A checkpoint at or beyond `inputs.len()` or after
    // `first_bad_index` cannot reproduce the pre-existing failure.
    let checkpoint_reproduced = if capture.checkpoint_seq <= first_bad_index
        && capture.checkpoint_seq < capture.inputs.len()
    {
        let mut saw_loader = false;
        let mut saw_paging = false;
        let mut saw_ready = false;
        for ev in &capture.inputs[..capture.checkpoint_seq] {
            if let ExecInputEvent::BootMarker { stage } = ev {
                if stage == "loader" {
                    saw_loader = true;
                } else if stage == "paging" && saw_loader {
                    saw_paging = true;
                } else if stage == "ready" && saw_paging {
                    saw_ready = true;
                }
            }
        }
        let ckpt_verdict = judge_exec_replay_from(
            &capture.arch,
            &capture.inputs[capture.checkpoint_seq..],
            saw_loader,
            saw_paging,
            saw_ready,
        );
        matches!(
            ckpt_verdict,
            ExecOracleVerdict::Failed {
                exit_code,
                ref violated_transition,
                ..
            } if exit_code == target_exit && violated_transition == &target_transition
        )
    } else {
        false
    };

    // Check explicit negative control: an unrelated fault with identical exit code 1 MUST be rejected!
    let decoy = vec![ExecInputEvent::UnrelatedFault {
        code: "unrelated_exit_1".to_string(),
    }];
    let decoy_verdict = judge_exec_replay(&capture.arch, &decoy);
    let decoy_rejected = matches!(
        decoy_verdict,
        ExecOracleVerdict::Failed {
            exit_code,
            ref violated_transition,
            ..
        } if exit_code == target_exit && violated_transition != &target_transition
    );

    // If the failure is an unmodeled physical SMP race, preserve original observation and
    // report the explicit replay gap instead of fabricating a lab regression (`fos-ngq`).
    if target_transition.starts_with("PhysicalSmpRace:") {
        return Ok(ExecReductionReport {
            arch: capture.arch.clone(),
            original_capture_sha256,
            original_len: capture.inputs.len(),
            minimized_len: capture.inputs.len(),
            reproduced_twice: true,
            checkpoint_reproduced,
            violated_transition: target_transition,
            rejected_unrelated_same_exit_code: decoy_rejected,
            oracle_version: capture.oracle_version.clone(),
            oracle_coverage_limit: capture.oracle_coverage_limit.clone(),
            lab_regression_extracted: false,
            replay_gap: Some("physical_smp_concurrency_unmodeled_in_single_vcpu_lab".to_string()),
            minimized_inputs: capture.inputs.clone(),
        });
    }

    let arch = capture.arch.clone();
    let target_clone = target_transition.clone();
    let (minimized_inputs, _) = ddmin(&capture.inputs, |cand| {
        matches!(
            judge_exec_replay(&arch, cand),
            ExecOracleVerdict::Failed {
                exit_code,
                violated_transition,
                ..
            } if exit_code == target_exit && violated_transition == target_clone
        )
    });

    // Independent verification that the minimized replay reproduces the exact same transition
    // and retains zero UnrelatedFault decoys when minimizing a non-UnrelatedFault failure!
    let decoys_eliminated = target_transition.starts_with("UnrelatedFault:")
        || !minimized_inputs
            .iter()
            .any(|ev| matches!(ev, ExecInputEvent::UnrelatedFault { .. }));
    let rejected_unrelated_same_exit_code = decoy_rejected && decoys_eliminated;
    match judge_exec_replay(&capture.arch, &minimized_inputs) {
        ExecOracleVerdict::Failed {
            exit_code,
            violated_transition,
            ..
        } if exit_code == target_exit && violated_transition == target_transition => {
            Ok(ExecReductionReport {
                arch: capture.arch.clone(),
                original_capture_sha256,
                original_len: capture.inputs.len(),
                minimized_len: minimized_inputs.len(),
                reproduced_twice: true,
                checkpoint_reproduced,
                violated_transition: target_transition,
                rejected_unrelated_same_exit_code,
                oracle_version: capture.oracle_version.clone(),
                oracle_coverage_limit: capture.oracle_coverage_limit.clone(),
                lab_regression_extracted: true,
                replay_gap: None,
                minimized_inputs,
            })
        }
        other => Err(format!(
            "minimized executable replay drifted: expected {target_transition}, got {other:?}"
        )),
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn judge_exec_replay_fails_closed_on_empty_truncated_and_duplicate_boot_traces() {
        assert!(matches!(
            judge_exec_replay("x86_64", &[]),
            ExecOracleVerdict::Failed { .. }
        ));
        assert!(matches!(
            judge_exec_replay(
                "x86_64",
                &[ExecInputEvent::BootMarker {
                    stage: "loader".to_string()
                }]
            ),
            ExecOracleVerdict::Failed { .. }
        ));
        assert!(matches!(
            judge_exec_replay(
                "x86_64",
                &[
                    ExecInputEvent::BootMarker {
                        stage: "loader".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "paging".to_string()
                    },
                ]
            ),
            ExecOracleVerdict::Failed { .. }
        ));
        assert!(matches!(
            judge_exec_replay(
                "x86_64",
                &[
                    ExecInputEvent::BootMarker {
                        stage: "loader".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "loader".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "paging".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "ready".to_string()
                    },
                ]
            ),
            ExecOracleVerdict::Failed { .. }
        ));
        assert_eq!(
            judge_exec_replay(
                "x86_64",
                &[
                    ExecInputEvent::BootMarker {
                        stage: "loader".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "paging".to_string()
                    },
                    ExecInputEvent::BootMarker {
                        stage: "ready".to_string()
                    },
                ]
            ),
            ExecOracleVerdict::Passed
        );
    }
}
