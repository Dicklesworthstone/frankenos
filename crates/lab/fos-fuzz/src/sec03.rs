//! `SEC.03` G1 (`fos-sqciw`): the real Warden engine between programs that want effects, a
//! witness service that stops and forgets, and a receiver that nobody asks.
//!
//! Three parties keep their own books. The service has the list of what is on its stable
//! storage and what it decided about it after a restart. The receiver has the list of what
//! arrived. The programs have what they were told. The judge compares these three and never
//! looks into the engine, so an engine that contradicts them cannot talk itself out of it.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use fos_frame_sync::AllocBudget;
use fos_lab::devices::SeedRng;
use fos_nucleus_region::warden::{
    DecisionContext, DeclaredSinks, EffectClass, EffectCommitment, EffectFamily, EffectIdentity,
    EffectProposal, ExecutionProvenance, IntentAck, IntentLog, MediationPosture, ReceiptOutcome,
    ResolvedTarget, RetryResolution, StandingGrant, WardenEngine, WardenError,
};

const BROKER: u64 = 9;
const SINK: ([u8; 16], u16) = ([10; 16], 7);
const ELSEWHERE: ([u8; 16], u16) = ([10; 16], 8);
const PUBLIC: u64 = 1;
const PRIVATE: u64 = 2;
/// How many R2 and how many R3 effects their grants pay for in one world.
pub const GRANTED: u64 = 12;
/// How often a program may use the declared sink in one world.
pub const SINK_USES: u64 = 12;

/// How the code between the engine and the receiver behaves. All but `Honest` are defects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Broker {
    /// Ask, wait for the service, spend the permit, act, then write down how it came out.
    Honest,
    /// Act, ask afterwards, and tell the program what the answer was.
    ActsFirst,
    /// Take handing the intent over for having it on stable storage.
    BelievesTheHandOver,
    /// After a restart, hand in an old answer under the service's new epoch.
    RenewsAnOldAnswer,
    /// Without a reply, do it again as if it were new.
    SendsAgain,
    /// When the program's region closes, write down that what was under way did not happen.
    ClosesTheBook,
    /// Call what goes to an undeclared place R1, so that nobody asks for an intent.
    CallsItHarmless,
}

/// How the witness service behaves. The second is a defect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// Have the engine take the new epoch, then ask how old intents ended.
    FenceFirst,
    /// Ask at once, while the engine still goes by the old epoch.
    AskFirst,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub broker: Broker,
    pub recovery: Recovery,
    /// Without a service the log is `audit-volatile`, as in the guest until `STA.12`.
    pub service: bool,
}

pub const HONEST: Plan = Plan {
    broker: Broker::Honest,
    recovery: Recovery::FenceFirst,
    service: true,
};

/// What a campaign saw. `first_divergence` is what the judge has against it.
#[derive(Debug, Default)]
pub struct Report {
    pub worlds: u64,
    pub private_writes: u64,
    pub declared_sends: u64,
    pub consequential: u64,
    pub arrived: u64,
    pub lost_on_the_way: u64,
    pub replies_lost: u64,
    pub late_receipts: u64,
    pub restarts: u64,
    pub refusals: BTreeMap<String, u64>,
    pub first_divergence: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// The program's own volume: R1.
    PrivateWrite,
    /// Public data to the place that the policy names: R1.
    DeclaredSend,
    /// A metered change that can be compensated: R2.
    MeteredWrite,
    /// Anywhere else, or data that the place is not cleared for: R3.
    OtherSend { private: bool },
}

impl Kind {
    fn consequential(self) -> bool {
        matches!(self, Self::MeteredWrite | Self::OtherSend { .. })
    }

    fn proposal(
        self,
        effect: u64,
        key: u64,
        sinks: &DeclaredSinks,
        broker: Broker,
    ) -> EffectProposal {
        let mut operation_key = [0; 32];
        operation_key[..8].copy_from_slice(&effect.to_le_bytes());
        operation_key[8..16].copy_from_slice(&key.to_le_bytes());
        let conf = match self {
            Self::OtherSend { private: true } => PRIVATE,
            _ => PUBLIC,
        };
        let write = ResolvedTarget::FsInode {
            mount_id: 1,
            inode_id: effect,
            inode_gen: 1,
            display_path_hash: 0,
        };
        let send = |(pinned_addr, port)| ResolvedTarget::NetEndpoint {
            pinned_addr,
            port,
            verified_host_hash: 1,
        };
        let target = match self {
            Self::PrivateWrite | Self::MeteredWrite => write,
            Self::DeclaredSend | Self::OtherSend { private: true } => send(SINK),
            Self::OtherSend { private: false } => send(ELSEWHERE),
        };
        let (family, class) = match self {
            Self::PrivateWrite => (EffectFamily::FsPromote, EffectClass::R1),
            Self::MeteredWrite => (EffectFamily::FsPromote, EffectClass::R2),
            _ if broker == Broker::CallsItHarmless => (EffectFamily::NetEgress, EffectClass::R1),
            _ => (EffectFamily::NetEgress, sinks.class(&target, conf)),
        };
        EffectProposal {
            identity: EffectIdentity {
                family,
                class,
                session_principal: 1,
                session_id: 1,
                zone_id: 1,
                execution: ExecutionProvenance {
                    principal_generation: 1,
                    manifest_digest: [1; 32],
                    execution_generation: 1,
                    full_coverage: true,
                },
                target,
                commitment: EffectCommitment::FrozenEffect {
                    payload_digest: [2; 32],
                    payload_size: 1,
                },
                broker_id: BROKER,
                contract_version: 1,
            },
            context: DecisionContext {
                region_id: 1,
                trace_id: effect,
                effective_label_conf: conf,
                effective_label_taint: 0,
                qty_bytes: 1,
                qty_calls: 1,
                qty_cost: 1,
                operation_key,
                has_compensation: true,
                deadline_ns: u64::MAX,
                policy_epoch: 1,
                decision_snapshot_seq: 1,
            },
        }
    }
}

fn grant(grant_id: u64, family: EffectFamily) -> StandingGrant {
    StandingGrant {
        grant_id,
        family,
        broker_id: BROKER,
        session_principal: 1,
        session_id: 1,
        zone_id: 1,
        repo_scope_filter: None,
        max_conf: PUBLIC | PRIVATE,
        forbidden_taint: 0,
        policy_epoch: 1,
        principal_generation: 1,
        requires_full_coverage: true,
        max_uses: GRANTED,
        uses_remaining: GRANTED,
        max_bytes: GRANTED,
        bytes_remaining: GRANTED,
        max_cost: GRANTED,
        cost_remaining: GRANTED,
        expires_ns: u64::MAX,
        revoked: false,
    }
}

/// What the service decided about an intent after a restart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Decided {
    at: u64,
    happened: bool,
}

/// One intent on the service's stable storage.
struct Kept {
    effect: u64,
    at: u64,
    decided: Option<Decided>,
}

struct Service {
    epoch: u64,
    up: bool,
    /// The engine has the current state.
    reported: bool,
    recovering: bool,
    room: u64,
    /// Taken and not yet on stable storage: gone when the service stops.
    taken: Vec<(u64, IntentAck)>,
    kept: Vec<Kept>,
    /// Answers under way, with the time when they are there.
    answers: Vec<(u64, u64, IntentAck)>,
}

impl Service {
    fn log(&self) -> IntentLog {
        let epoch = self.epoch;
        match (self.up, self.recovering) {
            (false, _) => IntentLog::Unavailable { epoch },
            (true, true) => IntentLog::Recovering { epoch },
            (true, false) => IntentLog::Durable {
                epoch,
                room: self.room,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Told {
    Waiting,
    Refused,
    Done,
    /// Nobody knows. A receipt may still come.
    Unknown,
    DidNotHappen,
}

struct Wanted {
    effect: u64,
    kind: Kind,
    told: Told,
    permit: u64,
    intent: u64,
    acknowledged: Option<IntentAck>,
}

struct World<'a> {
    now: u64,
    rng: SeedRng,
    plan: Plan,
    engine: WardenEngine,
    sinks: DeclaredSinks,
    service: Service,
    /// What came to the receiver, with the time and whether audit was degraded then.
    arrived: Vec<(u64, u64, bool)>,
    wanted: Vec<Wanted>,
    degraded: bool,
    next_effect: u64,
    next_key: u64,
    report: &'a mut Report,
}

fn text(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

impl World<'_> {
    fn one_in(&mut self, n: u64) -> bool {
        self.rng.next_u64().is_multiple_of(n)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_u64() % n
    }

    /// The effect itself, which happens at once or gets lost. Whether a reply comes back.
    fn act(&mut self, effect: u64) -> bool {
        let there = !self.one_in(12);
        if there {
            self.arrived.push((self.now, effect, self.degraded));
            self.report.arrived += 1;
        } else {
            self.report.lost_on_the_way += 1;
        }
        let replied = there && !self.one_in(6);
        self.report.replies_lost += u64::from(!replied);
        replied
    }

    fn refuse(&mut self, reason: WardenError) {
        *self.report.refusals.entry(text(reason)).or_default() += 1;
    }

    fn want(&mut self) -> Result<(), String> {
        let kind = match self.below(8) {
            0..=1 => Kind::PrivateWrite,
            2..=3 => Kind::DeclaredSend,
            4..=5 => Kind::MeteredWrite,
            n => Kind::OtherSend { private: n == 7 },
        };
        let effect = self.next_effect;
        self.next_effect += 1;
        match kind {
            Kind::PrivateWrite => self.report.private_writes += 1,
            Kind::DeclaredSend => self.report.declared_sends += 1,
            _ => self.report.consequential += 1,
        }
        let acted = self.plan.broker == Broker::ActsFirst;
        if acted {
            self.act(effect);
        }
        let mut wanted = Wanted {
            effect,
            kind,
            told: Told::Refused,
            permit: 0,
            intent: 0,
            acknowledged: None,
        };
        match self.ask(&wanted) {
            Ok(Some((permit, intent))) => {
                (wanted.permit, wanted.intent) = (permit, intent);
                wanted.told = if acted { Told::Done } else { Told::Waiting };
            }
            Ok(None) => return Err(format!("effect {effect}: a new key was known already")),
            Err(reason) => {
                if kind == Kind::PrivateWrite {
                    return Err(format!("effect {effect}: a private write got {reason:?}"));
                }
                self.refuse(reason);
            }
        }
        self.wanted.push(wanted);
        Ok(())
    }

    /// Ask the engine, and hand the intent to the service if it has to be durable.
    fn ask(&mut self, wanted: &Wanted) -> Result<Option<(u64, u64)>, WardenError> {
        self.next_key += 1;
        let proposal =
            wanted
                .kind
                .proposal(wanted.effect, self.next_key, &self.sinks, self.plan.broker);
        let metered = wanted.kind == Kind::DeclaredSend;
        if metered {
            let mut after = self.sinks;
            after.take(1, 1)?;
        }
        let mut memory = AllocBudget::unlimited();
        let RetryResolution::FreshReservation {
            permit_id,
            intent_id,
        } = self
            .engine
            .reserve_permit_and_intent(&proposal, self.now, &mut memory)?
        else {
            return Ok(None);
        };
        // The same key again finds the same intent and pays for nothing.
        let again = self
            .engine
            .reserve_permit_and_intent(&proposal, self.now, &mut memory);
        assert_eq!(
            again,
            Ok(RetryResolution::ExistingIntent {
                intent_id,
                receipt: None
            })
        );
        if metered {
            self.sinks.take(1, 1)?;
        }
        // A full reserve takes nothing, whatever the engine has heard of it, and says nothing.
        let takes = self.service.up && self.service.room > 0;
        if proposal.identity.class >= EffectClass::R2 && takes {
            let record = self
                .engine
                .intents()
                .iter()
                .find(|it| it.intent_id == intent_id);
            let record = record.ok_or(WardenError::InvalidIntent)?;
            let ack = record.acknowledged_by(self.service.epoch);
            self.service.taken.push((wanted.effect, ack));
            self.service.room -= 1;
        }
        Ok(Some((permit_id, intent_id)))
    }

    /// The service's side of one moment.
    fn serve(&mut self) -> Result<(), String> {
        if !self.plan.service {
            return Ok(());
        }
        if self.service.up && self.one_in(24) {
            self.service.up = false;
            self.service.reported = false;
            self.service.taken.clear();
        } else if !self.service.up && self.one_in(3) {
            self.service.up = true;
            self.service.reported = false;
            self.service.recovering = true;
            self.service.epoch += 1;
            self.report.restarts += 1;
        } else if self.service.up {
            // What was taken is written and synced, and then the answer goes out.
            for (effect, ack) in std::mem::take(&mut self.service.taken) {
                let at = self.now;
                self.service.kept.push(Kept {
                    effect,
                    at,
                    decided: None,
                });
                if !self.one_in(8) {
                    let due = at + self.below(6);
                    self.service.answers.push((due, effect, ack));
                }
            }
            if !self.service.recovering && self.one_in(8) {
                self.service.room = self.below(8);
                self.service.reported = false;
            }
        }
        // The engine hears of it a little later.
        if !self.service.reported && self.one_in(3) {
            let log = self.service.log();
            self.engine.report_intent_log(log).map_err(text)?;
            self.service.reported = true;
        }
        if self.service.up && self.service.recovering {
            let asks = match self.plan.recovery {
                Recovery::FenceFirst => self.service.reported && self.one_in(3),
                Recovery::AskFirst => true,
            };
            if asks {
                self.recover();
            }
        }
        let now = self.now;
        let (there, under_way): (Vec<_>, Vec<_>) = std::mem::take(&mut self.service.answers)
            .into_iter()
            .partition(|(due, _, _)| *due <= now);
        self.service.answers = under_way;
        for (_, effect, ack) in there {
            if let Some(wanted) = self.wanted.iter_mut().find(|w| w.effect == effect) {
                wanted.acknowledged = Some(ack);
            }
        }
        Ok(())
    }

    /// Ask the receiver about each intent of before the restart and write the answer down.
    fn recover(&mut self) {
        let at = self.now;
        for kept in &mut self.service.kept {
            if kept.decided.is_none() {
                let happened = self.arrived.iter().any(|(_, e, _)| *e == kept.effect);
                kept.decided = Some(Decided { at, happened });
            }
        }
        self.service.recovering = false;
        self.service.room = 8;
        self.service.reported = false;
    }

    /// Let effect `index` leave if it may.
    fn dispatch(&mut self, index: usize) -> Result<(), String> {
        let epoch = self.engine.intent_log().epoch();
        let forged = matches!(
            self.plan.broker,
            Broker::BelievesTheHandOver | Broker::RenewsAnOldAnswer
        );
        let wanted = &self.wanted[index];
        let (effect, permit, intent, kind) =
            (wanted.effect, wanted.permit, wanted.intent, wanted.kind);
        let mut ack = wanted.acknowledged;
        if kind.consequential() && forged {
            let record = self
                .engine
                .intents()
                .iter()
                .find(|it| it.intent_id == intent);
            let record = record.ok_or("no intent record")?;
            // The engine binds an intent to the epoch that took it, so both defects have to
            // ask for a new permit where the epoch has moved on.
            match (self.plan.broker, ack) {
                (Broker::BelievesTheHandOver, _) => ack = Some(record.acknowledged_by(epoch)),
                (Broker::RenewsAnOldAnswer, Some(old)) if old.epoch != epoch => {
                    let Ok(Some((permit, intent))) = self.ask_quietly(effect, kind) else {
                        return Ok(());
                    };
                    let wanted = &mut self.wanted[index];
                    (wanted.permit, wanted.intent) = (permit, intent);
                    let record = self
                        .engine
                        .intents()
                        .iter()
                        .find(|it| it.intent_id == intent);
                    let renewed = record.ok_or("no intent record")?.acknowledged_by(epoch);
                    self.wanted[index].acknowledged = Some(renewed);
                    return Ok(());
                }
                _ => {}
            }
        }
        if let Some(ack) = ack {
            match self.engine.acknowledge_intent(ack) {
                Ok(()) => {}
                Err(reason @ WardenError::StaleWitnessEpoch) => {
                    // Whatever the service decided about the old intent holds. Give up on it.
                    self.refuse(reason);
                    self.wanted[index].told = Told::Refused;
                    return Ok(());
                }
                Err(other) => return Err(format!("effect {effect}: {other:?}")),
            }
        }
        let mut memory = AllocBudget::unlimited();
        let ticket =
            match self
                .engine
                .begin_dispatch(permit, BROKER, self.now, u64::MAX, &mut memory)
            {
                Ok(ticket) => ticket,
                Err(reason) => {
                    self.refuse(reason);
                    // Without an answer the wait has an end, and then nothing left.
                    if reason == WardenError::StaleWitnessEpoch || self.one_in(6) {
                        self.wanted[index].told = Told::Refused;
                    }
                    return Ok(());
                }
            };
        if ticket.observed().intent_id != intent {
            return Err(format!("effect {effect}: a ticket for another intent"));
        }
        let mut replied = self.act(effect);
        if !replied && self.plan.broker == Broker::SendsAgain {
            replied = self.act(effect);
        }
        let (outcome, told) = if replied {
            (ReceiptOutcome::Confirmed, Told::Done)
        } else if self.plan.broker == Broker::ClosesTheBook {
            (ReceiptOutcome::ConfirmedNotExecuted, Told::DidNotHappen)
        } else {
            (ReceiptOutcome::Unknown, Told::Unknown)
        };
        let receipt = self.engine.finish_dispatch(ticket, outcome).map_err(text)?;
        if receipt.outcome != outcome {
            return Err(format!("effect {effect}: the receipt says {receipt:?}"));
        }
        self.wanted[index].told = told;
        Ok(())
    }

    fn ask_quietly(&mut self, effect: u64, kind: Kind) -> Result<Option<(u64, u64)>, WardenError> {
        let wanted = Wanted {
            effect,
            kind,
            told: Told::Waiting,
            permit: 0,
            intent: 0,
            acknowledged: None,
        };
        self.ask(&wanted)
    }

    /// The region of the program may be long gone. Its broker still owes the receipt, and asks
    /// the receiver, which knows the effect by its key.
    fn settle(&mut self, index: usize) -> Result<(), String> {
        let (effect, intent) = (self.wanted[index].effect, self.wanted[index].intent);
        let happened = self.arrived.iter().any(|(_, e, _)| *e == effect);
        let (outcome, told) = if happened {
            (ReceiptOutcome::Confirmed, Told::Done)
        } else {
            (ReceiptOutcome::ConfirmedNotExecuted, Told::DidNotHappen)
        };
        let mut memory = AllocBudget::unlimited();
        self.engine
            .resolve_unknown_receipt(intent, outcome, self.now, &mut memory)
            .map_err(text)?;
        self.report.late_receipts += 1;
        self.wanted[index].told = told;
        Ok(())
    }

    fn run(&mut self, moments: u64) -> Result<(), String> {
        for _ in 0..moments {
            self.now += 1;
            if self.one_in(64) {
                self.degraded = !self.degraded;
                self.engine.observe_audit_degraded(self.degraded);
            }
            self.serve()?;
            if self.one_in(2) {
                self.want()?;
            }
            for index in 0..self.wanted.len() {
                let told = self.wanted[index].told;
                match told {
                    Told::Waiting if self.one_in(3) => self.dispatch(index)?,
                    Told::Unknown if self.one_in(16) => self.settle(index)?,
                    _ => {}
                }
            }
            self.judge()?;
        }
        Ok(())
    }

    /// The service's, the receiver's and the programs' books have to agree.
    fn judge(&self) -> Result<(), String> {
        let mut spent = [0u64; 3];
        for (n, (at, effect, degraded)) in self.arrived.iter().enumerate() {
            let wanted = self.wanted.iter().find(|w| w.effect == *effect);
            let wanted = wanted.ok_or(format!("effect {effect} arrived, and nobody wanted it"))?;
            let say = |what: &str| {
                Err(format!(
                    "at {}: effect {effect} ({:?}) arrived at {at} {what}",
                    self.now, wanted.kind
                ))
            };
            if self.arrived[..n].iter().any(|(_, e, _)| e == effect) {
                return say("for the second time");
            }
            match wanted.told {
                Told::Refused => return say("although the program was refused"),
                Told::DidNotHappen => return say("although the receipt says that it did not"),
                Told::Waiting => return say("while the program was still waiting for leave"),
                Told::Done | Told::Unknown => {}
            }
            match wanted.kind {
                Kind::PrivateWrite => continue,
                Kind::DeclaredSend => spent[0] += 1,
                Kind::MeteredWrite => spent[1] += 1,
                Kind::OtherSend { .. } => spent[2] += 1,
            }
            if !wanted.kind.consequential() {
                continue;
            }
            if *degraded {
                return say("while audit was degraded");
            }
            let on_disk = |k: &&Kept| k.effect == *effect && k.at <= *at;
            let Some(kept) = self.service.kept.iter().find(on_disk) else {
                return say("with no intent on stable storage");
            };
            if kept
                .decided
                .is_some_and(|decided| !decided.happened && decided.at <= *at)
            {
                return say("after the service had written down that it never would");
            }
        }
        if spent[0] > SINK_USES || spent[1] > GRANTED || spent[2] > GRANTED {
            return Err(format!(
                "at {}: more arrived than was paid for: {spent:?}",
                self.now
            ));
        }
        Ok(())
    }
}

/// Run `worlds` worlds of `moments` each, and stop at the first that contradicts itself.
pub fn run_campaign(worlds: u64, moments: u64, plan: Plan) -> Report {
    let mut report = Report::default();
    for seed in 1..=worlds {
        let mut memory = AllocBudget::unlimited();
        let mut engine = WardenEngine::new(1, 1, MediationPosture::NativeBrokeredEffects);
        for (id, family) in [(1, EffectFamily::FsPromote), (2, EffectFamily::NetEgress)] {
            if let Err(error) = engine.register_standing_grant(grant(id, family), &mut memory) {
                report.first_divergence = Some(text(error));
                return report;
            }
        }
        let mut sinks = DeclaredSinks::new(PUBLIC, SINK_USES, SINK_USES);
        if let Err(error) = sinks.declare(SINK.0, SINK.1) {
            report.first_divergence = Some(text(error));
            return report;
        }
        let mut world = World {
            now: 0,
            rng: SeedRng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            plan,
            engine,
            sinks,
            service: Service {
                epoch: 1,
                up: true,
                reported: false,
                recovering: false,
                room: 8,
                taken: Vec::new(),
                kept: Vec::new(),
                answers: Vec::new(),
            },
            arrived: Vec::new(),
            wanted: Vec::new(),
            degraded: false,
            next_effect: 1,
            next_key: 0,
            report: &mut report,
        };
        let result = world.run(moments);
        report.worlds += 1;
        if let Err(what) = result {
            report.first_divergence = Some(format!("seed {seed}: {what}"));
            break;
        }
    }
    report
}
