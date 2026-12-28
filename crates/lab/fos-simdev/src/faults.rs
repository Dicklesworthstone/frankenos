//! Device fault-class response table, pre/post-completion fault injection, and
//! deterministic replayable boot fault plans (`fos-f7f`, plan §§11.11, 29.2).

use crate::clock::{EntropyTape, VirtualClock, VirtualIrqController};
use crate::sha256::sha256_hex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionSide {
    PreCompletion,
    PostCompletion,
}

impl CompletionSide {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreCompletion => "pre-completion",
            Self::PostCompletion => "post-completion",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultClass {
    LostCompletion,
    DelayedIrq,
    SpuriousIrq,
    ClockJump,
    EntropyExhausted,
    DeviceDisappeared,
    TornWrite,
    LostFlush,
    BitFlip,
    CorruptPacket,
}

impl FaultClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LostCompletion => "LostCompletion",
            Self::DelayedIrq => "DelayedIrq",
            Self::SpuriousIrq => "SpuriousIrq",
            Self::ClockJump => "ClockJump",
            Self::EntropyExhausted => "EntropyExhausted",
            Self::DeviceDisappeared => "DeviceDisappeared",
            Self::TornWrite => "TornWrite",
            Self::LostFlush => "LostFlush",
            Self::BitFlip => "BitFlip",
            Self::CorruptPacket => "CorruptPacket",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "LostCompletion" => Some(Self::LostCompletion),
            "DelayedIrq" => Some(Self::DelayedIrq),
            "SpuriousIrq" => Some(Self::SpuriousIrq),
            "ClockJump" => Some(Self::ClockJump),
            "EntropyExhausted" => Some(Self::EntropyExhausted),
            "DeviceDisappeared" => Some(Self::DeviceDisappeared),
            "TornWrite" => Some(Self::TornWrite),
            "LostFlush" => Some(Self::LostFlush),
            "BitFlip" => Some(Self::BitFlip),
            "CorruptPacket" => Some(Self::CorruptPacket),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultClassRow {
    pub class: FaultClass,
    pub side: CompletionSide,
    pub earliest_visible_response: &'static str,
    pub typed_error: &'static str,
}

/// Complete frozen LAB.03 G0 fault-class response table (§11.11, `fos-f7f`).
pub const FAULT_RESPONSE_TABLE: &[FaultClassRow] = &[
    FaultClassRow {
        class: FaultClass::LostCompletion,
        side: CompletionSide::PreCompletion,
        earliest_visible_response: "missing-completion deadline timeout; slot stays pending",
        typed_error: "MissingCompletion",
    },
    FaultClassRow {
        class: FaultClass::DelayedIrq,
        side: CompletionSide::PostCompletion,
        earliest_visible_response: "completion observed at delayed tick >= submit_tick + delay",
        typed_error: "DelayedDelivery",
    },
    FaultClassRow {
        class: FaultClass::SpuriousIrq,
        side: CompletionSide::PreCompletion,
        earliest_visible_response: "spurious vector logged with zero matching completion",
        typed_error: "SpuriousInterrupt",
    },
    FaultClassRow {
        class: FaultClass::ClockJump,
        side: CompletionSide::PreCompletion,
        earliest_visible_response: "simultaneous expiry sweep fires all crossed deadlines in canonical order",
        typed_error: "ClockJumpObserved",
    },
    FaultClassRow {
        class: FaultClass::EntropyExhausted,
        side: CompletionSide::PreCompletion,
        earliest_visible_response: "deterministic EntropyExhausted refusal without host RNG fallback",
        typed_error: "EntropyExhausted",
    },
    FaultClassRow {
        class: FaultClass::DeviceDisappeared,
        side: CompletionSide::PreCompletion,
        earliest_visible_response: "device quarantined; pending queue fails closed with DeviceGone",
        typed_error: "DeviceGone",
    },
    FaultClassRow {
        class: FaultClass::TornWrite,
        side: CompletionSide::PostCompletion,
        earliest_visible_response: "integrity checksum mismatch on post-crash replay read",
        typed_error: "IntegrityMismatch",
    },
    FaultClassRow {
        class: FaultClass::LostFlush,
        side: CompletionSide::PostCompletion,
        earliest_visible_response: "acknowledged flush absent after power-cut recovery check",
        typed_error: "DurabilityRegression",
    },
    FaultClassRow {
        class: FaultClass::BitFlip,
        side: CompletionSide::PostCompletion,
        earliest_visible_response: "digest verification fails on corrupted block payload",
        typed_error: "BitFlipDetected",
    },
    FaultClassRow {
        class: FaultClass::CorruptPacket,
        side: CompletionSide::PostCompletion,
        earliest_visible_response: "frame parser rejects corrupted wire checksum before delivery",
        typed_error: "CorruptFrame",
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultRule {
    pub device: String,
    pub request_id: u32,
    pub class: FaultClass,
    pub side: CompletionSide,
    pub delay_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultPlan {
    pub schema: u32,
    pub seed: u64,
    pub entropy_hex: String,
    pub deadline_tick: u64,
    pub rules: Vec<FaultRule>,
}

impl FaultPlan {
    /// Deterministic line-oriented canonical serialization (zero external parser needed).
    pub fn to_canonical_text(&self) -> String {
        let mut out = format!(
            "schema={}\nseed={}\nentropy_hex={}\ndeadline_tick={}\n",
            self.schema, self.seed, self.entropy_hex, self.deadline_tick
        );
        for r in &self.rules {
            out.push_str(&format!(
                "rule={}|{}|{}|{}|{}\n",
                r.device,
                r.request_id,
                r.class.as_str(),
                r.side.as_str(),
                r.delay_ticks
            ));
        }
        out
    }

    pub fn from_canonical_text(text: &str) -> Result<Self, String> {
        let mut schema = None;
        let mut seed = None;
        let mut entropy_hex = None;
        let mut deadline_tick = None;
        let mut rules = Vec::new();

        for (line_no, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key=value", line_no + 1));
            };
            match k {
                "schema" => {
                    if schema.is_some() {
                        return Err(format!("line {}: duplicate schema", line_no + 1));
                    }
                    schema = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("line {}: bad schema", line_no + 1))?,
                    );
                }
                "seed" => {
                    if seed.is_some() {
                        return Err(format!("line {}: duplicate seed", line_no + 1));
                    }
                    seed = Some(
                        v.parse::<u64>()
                            .map_err(|_| format!("line {}: bad seed", line_no + 1))?,
                    );
                }
                "entropy_hex" => {
                    if entropy_hex.is_some() {
                        return Err(format!("line {}: duplicate entropy_hex", line_no + 1));
                    }
                    let _ = decode_hex(v)
                        .map_err(|e| format!("line {}: bad entropy_hex: {e}", line_no + 1))?;
                    entropy_hex = Some(v.to_string());
                }
                "deadline_tick" => {
                    if deadline_tick.is_some() {
                        return Err(format!("line {}: duplicate deadline_tick", line_no + 1));
                    }
                    deadline_tick = Some(
                        v.parse::<u64>()
                            .map_err(|_| format!("line {}: bad deadline_tick", line_no + 1))?,
                    );
                }
                "rule" => {
                    let parts: Vec<&str> = v.split('|').collect();
                    if parts.len() != 5 {
                        return Err(format!("line {}: rule requires 5 fields", line_no + 1));
                    }
                    if parts[0].is_empty() {
                        return Err(format!("line {}: empty device name", line_no + 1));
                    }
                    let req_id = parts[1]
                        .parse::<u32>()
                        .map_err(|_| format!("line {}: bad request_id", line_no + 1))?;
                    let class = FaultClass::parse(parts[2]).ok_or_else(|| {
                        format!("line {}: unknown fault class {}", line_no + 1, parts[2])
                    })?;
                    let side = match parts[3] {
                        "pre-completion" => CompletionSide::PreCompletion,
                        "post-completion" => CompletionSide::PostCompletion,
                        other => return Err(format!("line {}: unknown side {other}", line_no + 1)),
                    };
                    let delay = parts[4]
                        .parse::<u64>()
                        .map_err(|_| format!("line {}: bad delay_ticks", line_no + 1))?;
                    rules.push(FaultRule {
                        device: parts[0].to_string(),
                        request_id: req_id,
                        class,
                        side,
                        delay_ticks: delay,
                    });
                }
                other => return Err(format!("line {}: unknown key `{other}`", line_no + 1)),
            }
        }

        let schema = schema.ok_or_else(|| "missing schema".to_string())?;
        if schema != 1 {
            return Err(format!("unsupported fault plan schema {schema}"));
        }
        Ok(Self {
            schema,
            seed: seed.ok_or_else(|| "missing seed".to_string())?,
            entropy_hex: entropy_hex.ok_or_else(|| "missing entropy_hex".to_string())?,
            deadline_tick: deadline_tick.ok_or_else(|| "missing deadline_tick".to_string())?,
            rules,
        })
    }

    pub fn plan_sha256(&self) -> String {
        sha256_hex(self.to_canonical_text().as_bytes())
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_string());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair_bytes = &bytes[i..i + 2];
        if !pair_bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex byte".to_string());
        }
        let pair = std::str::from_utf8(pair_bytes).map_err(|_| "non-utf8 hex")?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex byte {pair:?}"))?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootTraceReport {
    pub status: &'static str,
    pub plan_sha256: String,
    pub trace_sha256: String,
    pub earliest_fault: Option<String>,
    pub missing_completions: Vec<u32>,
    pub events: Vec<String>,
}

/// Execute a deterministic boot device scenario governed exclusively by `plan` (`fos-8x4`, `fos-f7f`).
pub fn execute_boot_plan(plan: &FaultPlan) -> Result<BootTraceReport, String> {
    let tape_bytes = decode_hex(&plan.entropy_hex)?;
    for rule in &plan.rules {
        if rule.device != "boot-block" || rule.request_id != 1 {
            return Err(format!(
                "unsupported boot fault rule target `{}` request_id={} (expected `boot-block` request_id=1)",
                rule.device, rule.request_id
            ));
        }
        let expected_side = FAULT_RESPONSE_TABLE
            .iter()
            .find(|row| row.class == rule.class)
            .map(|row| row.side)
            .ok_or_else(|| format!("unknown fault class {}", rule.class.as_str()))?;
        if rule.side != expected_side {
            return Err(format!(
                "fault rule class {} requires side {} (got {})",
                rule.class.as_str(),
                expected_side.as_str(),
                rule.side.as_str()
            ));
        }
    }
    let mut clock = VirtualClock::new();
    let mut irqc = VirtualIrqController::new();
    let mut entropy = EntropyTape::new(tape_bytes);
    let mut events = Vec::new();
    let mut earliest_fault: Option<String> = None;
    let mut missing_completions: Vec<u32> = Vec::new();

    // Schedule two simultaneous timers at tick 10 and a boot block read request #1 at tick 5.
    clock.schedule_timer(2, 10, 0x22);
    clock.schedule_timer(1, 10, 0x21);
    events.push(format!("t=0:boot:start:seed={}", plan.seed));

    let mut req1_completed = false;
    let mut req1_device_gone = false;
    let mut post_completion_faults: Vec<FaultClass> = Vec::new();
    let mut clock_jump_target: Option<u64> = None;

    if plan.deadline_tick >= 5 {
        let _timers = clock
            .advance_to(5)
            .expect("fresh virtual clock starts at tick 0 before advancing to tick 5");
        events.push("t=5:dev=boot-block:submit:req=1".to_string());
        irqc.enqueue(5, 0x30, 5, false);

        // Inspect fault rules for boot-block request #1.
        let mut req1_dropped = false;
        let mut req1_delay = 0u128;
        for rule in &plan.rules {
            if rule.device == "boot-block" && rule.request_id == 1 {
                match rule.class {
                    FaultClass::LostCompletion => {
                        req1_dropped = true;
                        events.push(format!(
                            "t=5:fault:inject:dev=boot-block:req=1:class=LostCompletion:side={}",
                            rule.side.as_str()
                        ));
                    }
                    FaultClass::DeviceDisappeared => {
                        req1_dropped = true;
                        req1_device_gone = true;
                        events.push(format!(
                            "t=5:fault:inject:dev=boot-block:req=1:class=DeviceDisappeared:side={}",
                            rule.side.as_str()
                        ));
                        let msg = "DeviceGone:dev=boot-block:req=1:tick=5".to_string();
                        events.push(format!("t=5:dev=boot-block:quarantined:{msg}"));
                        if earliest_fault.is_none() {
                            earliest_fault = Some(msg);
                        }
                    }
                    FaultClass::DelayedIrq => {
                        req1_delay = req1_delay.saturating_add(u128::from(rule.delay_ticks));
                        events.push(format!(
                            "t=5:fault:inject:dev=boot-block:req=1:class=DelayedIrq:delay={req1_delay}"
                        ));
                    }
                    FaultClass::SpuriousIrq => {
                        irqc.enqueue(6, 0x7f, 3, true);
                        events.push("t=5:fault:inject:class=SpuriousIrq:vec=0x7f".to_string());
                    }
                    FaultClass::ClockJump => {
                        let jump_to = 5u64
                            .saturating_add(rule.delay_ticks.max(7))
                            .min(plan.deadline_tick);
                        clock_jump_target = Some(jump_to);
                        events.push(format!(
                            "t=5:fault:inject:dev=boot-block:req=1:class=ClockJump:target={jump_to}"
                        ));
                    }
                    FaultClass::TornWrite
                    | FaultClass::LostFlush
                    | FaultClass::BitFlip
                    | FaultClass::CorruptPacket => {
                        post_completion_faults.push(rule.class);
                        events.push(format!(
                            "t=5:fault:inject:dev={}:req={}:class={}:side={}",
                            rule.device,
                            rule.request_id,
                            rule.class.as_str(),
                            rule.side.as_str()
                        ));
                    }
                    FaultClass::EntropyExhausted => {
                        entropy = EntropyTape::new(Vec::new());
                        events.push(
                            "t=5:fault:inject:dev=boot-block:req=1:class=EntropyExhausted:side=pre-completion"
                                .to_string(),
                        );
                    }
                }
            }
        }

        if !req1_dropped
            && let Ok(tick) = u64::try_from(8u128.saturating_add(req1_delay))
        {
            irqc.enqueue(tick, 0x31, 6, false);
        }

        // Deliver IRQ 0x30 at tick 5 and draw 16 bytes of entropy during that scheduled IRQ (`fos-8x4`).
        for irq in irqc.poll_deliverable(5) {
            events.push(format!(
                "t=5:irq:deliver:vec={:#04x}:prio={}:spurious={}",
                irq.vector, irq.priority, irq.spurious
            ));
            if irq.vector == 0x30 {
                let mut buf = [0u8; 16];
                match entropy.fill(&mut buf, 5, Some(irq.vector)) {
                    Ok(()) => {
                        events.push(format!(
                            "t=5:entropy:ok:bytes=16:digest={}",
                            &sha256_hex(&buf)[..16]
                        ));
                    }
                    Err(refusal) => {
                        let msg = format!(
                            "{}:tick={}:irq={:#04x}:req={}:rem={}",
                            refusal.code,
                            refusal.tick,
                            refusal.irq_vector.unwrap_or(0),
                            refusal.requested,
                            refusal.remaining
                        );
                        events.push(format!("t=5:entropy:refused:{msg}"));
                        if earliest_fault.is_none() {
                            earliest_fault = Some(msg);
                        }
                    }
                }
            }
        }

        // If a ClockJump fault was injected, leap forward directly to the target tick
        // so all crossed deadlines sweep simultaneously in canonical order.
        if let Some(jump_tick) = clock_jump_target
            && jump_tick > clock.now()
        {
            if let Ok(timers) = clock.advance_to(jump_tick) {
                for tm in timers {
                    events.push(format!(
                        "t={jump_tick}:timer:fire:id={}:vec={:#04x}",
                        tm.timer_id, tm.vector
                    ));
                }
            }
            let msg = format!("ClockJumpObserved:from=5:to={jump_tick}");
            events.push(format!("t={jump_tick}:clock:jump:{msg}"));
            if earliest_fault.is_none() {
                earliest_fault = Some(msg);
            }
            for irq in irqc.poll_deliverable(jump_tick) {
                events.push(format!(
                    "t={jump_tick}:irq:deliver:vec={:#04x}:prio={}:spurious={}",
                    irq.vector, irq.priority, irq.spurious
                ));
                if irq.vector == 0x31 && !irq.spurious {
                    req1_completed = true;
                    events.push(format!("t={jump_tick}:dev=boot-block:complete:req=1"));
                    apply_post_completion_checks(
                        jump_tick,
                        &post_completion_faults,
                        &mut events,
                        &mut earliest_fault,
                    );
                }
            }
        }
    }

    // Event-driven simulation loop: advance to exact earliest pending timer or IRQ tick,
    // never stepping past `plan.deadline_tick` and never delaying an IRQ to a hardcoded tick.
    loop {
        let next_tick = match (clock.next_deadline(), irqc.next_deliverable_tick()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(t) = next_tick else {
            break;
        };
        if t > plan.deadline_tick {
            break;
        }
        let target = t.max(clock.now());
        if let Ok(timers) = clock.advance_to(target) {
            for tm in timers {
                events.push(format!(
                    "t={target}:timer:fire:id={}:vec={:#04x}",
                    tm.timer_id, tm.vector
                ));
            }
        }
        for irq in irqc.poll_deliverable(target) {
            events.push(format!(
                "t={target}:irq:deliver:vec={:#04x}:prio={}:spurious={}",
                irq.vector, irq.priority, irq.spurious
            ));
            if irq.vector == 0x31 && !irq.spurious {
                req1_completed = true;
                events.push(format!("t={target}:dev=boot-block:complete:req=1"));
                apply_post_completion_checks(
                    target,
                    &post_completion_faults,
                    &mut events,
                    &mut earliest_fault,
                );
            }
        }
    }

    if clock.now() < plan.deadline_tick {
        let _timers = clock
            .advance_to(plan.deadline_tick)
            .expect("guarded by clock.now() < plan.deadline_tick");
    }

    if !req1_completed {
        missing_completions.push(1);
        if !req1_device_gone {
            let msg = format!(
                "MissingCompletion:dev=boot-block:req=1:deadline={}",
                plan.deadline_tick
            );
            events.push(format!("t={}:boot:fault:{msg}", plan.deadline_tick));
            if earliest_fault.is_none() {
                earliest_fault = Some(msg);
            }
        }
    } else if earliest_fault.is_none() {
        events.push(format!("t={}:boot:ok", plan.deadline_tick));
    }

    let joined = events.join("\n");
    let trace_sha256 = sha256_hex(joined.as_bytes());
    let status = if earliest_fault.is_none() && missing_completions.is_empty() {
        "passed"
    } else {
        "faulted"
    };

    Ok(BootTraceReport {
        status,
        plan_sha256: plan.plan_sha256(),
        trace_sha256,
        earliest_fault,
        missing_completions,
        events,
    })
}

fn apply_post_completion_checks(
    tick: u64,
    faults: &[FaultClass],
    events: &mut Vec<String>,
    earliest_fault: &mut Option<String>,
) {
    for &cls in faults {
        let typed = match cls {
            FaultClass::TornWrite => "IntegrityMismatch",
            FaultClass::LostFlush => "DurabilityRegression",
            FaultClass::BitFlip => "BitFlipDetected",
            FaultClass::CorruptPacket => "CorruptFrame",
            _ => continue,
        };
        let msg = format!(
            "{typed}:dev=boot-block:req=1:class={}:tick={tick}",
            cls.as_str()
        );
        events.push(format!("t={tick}:post-completion:fault:{msg}"));
        if earliest_fault.is_none() {
            *earliest_fault = Some(msg);
        }
    }
}
