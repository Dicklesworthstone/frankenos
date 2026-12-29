//! `NUC.24 G2` (`fos-f8r2n`: `fos-oc23`, `fos-khqf`, `fos-po8f`, `fos-nykv`, `fos-swtr`, `fos-go8d`):
//! PTY custody and atomic endpoint checks — foreground controller & generation binding,
//! buffered mode-change watermark holding across guardian replacement, durable prefix /
//! retired-sequence input status, single-incarnation keeper recovery across supervisor loss,
//! and custom `VINTR` signal-authority + echo-headroom atomic reservation.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControllerToken {
    pub pty_generation: u64,
    pub foreground_pgid: u64,
    pub keeper_incarnation: u64,
    pub observed_watermark: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermiosState {
    pub canonical: bool,
    pub echo: bool,
    pub vintr_byte: u8,
}

impl Default for TermiosState {
    fn default() -> Self {
        Self {
            canonical: true,
            echo: true,
            vintr_byte: 0x03, // Ctrl-C
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputDisposition {
    KnownNotApplied { reason: String },
    DurablePrefix { accepted_bytes: usize, exit_code: i32 },
    DurableFull { accepted_bytes: usize },
    RetiredHistoryGap { seq: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyError {
    StaleControllerGeneration {
        expected_pty_gen: u64,
        expected_pgid: u64,
        observed_pty_gen: u64,
        observed_pgid: u64,
    },
    WithheldPendingWatermark {
        required_watermark: u64,
        observed_watermark: u64,
    },
    DisplacedKeeperIncarnation {
        active_incarnation: u64,
        observed_incarnation: u64,
    },
    SignalAuthorityRequired { vintr_byte: u8 },
    EchoHeadroomExhausted { needed: usize, available: usize },
    OperationRetiredNoRedelivery { op_key: String, seq: u64 },
    InputSlotBusy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputStatusRecord {
    pub op_key: String,
    pub seq: u64,
    pub epoch: u64,
    pub disposition: InputDisposition,
    pub retired: bool,
}

/// Region-owned PTY custody object enforcing atomic controller, watermark, keeper,
/// termios, echo-headroom, and durable-prefix invariants (`NUC.24 G2`).
#[derive(Clone, Debug)]
pub struct PtyCustody {
    pub pty_generation: u64,
    pub foreground_pgid: u64,
    pub keeper_incarnation: u64,
    pub termios: TermiosState,
    /// Monotonic watermark advanced when buffered output / mode-change replay catches up (`fos-khqf`).
    pub applied_watermark: u64,
    pub pending_mode_change_watermark: Option<u64>,
    pub guardian_replaying: bool,
    /// Echo buffer accounting (`fos-swtr`).
    pub echo_capacity: usize,
    pub echo_used: usize,
    /// Delivered byte stream per foreground target PGID (for verifying zero cross-job leakage!).
    delivered_by_pgid: BTreeMap<u64, Vec<u8>>,
    /// Durable operation-key -> sequence status records (`fos-po8f`).
    next_seq: u64,
    pub retired_seq: u64,
    ops_by_key: BTreeMap<String, InputStatusRecord>,
    op_payloads: BTreeMap<String, Vec<u8>>,
    pub signals_delivered: Vec<(u64, u8)>,
}

impl PtyCustody {
    pub fn new(initial_pgid: u64, echo_capacity: usize) -> Self {
        Self {
            pty_generation: 1,
            foreground_pgid: initial_pgid,
            keeper_incarnation: 1,
            termios: TermiosState::default(),
            applied_watermark: 1,
            pending_mode_change_watermark: None,
            guardian_replaying: false,
            echo_capacity,
            echo_used: 0,
            delivered_by_pgid: BTreeMap::new(),
            next_seq: 1,
            retired_seq: 0,
            ops_by_key: BTreeMap::new(),
            op_payloads: BTreeMap::new(),
            signals_delivered: Vec::new(),
        }
    }

    pub fn current_token(&self) -> ControllerToken {
        ControllerToken {
            pty_generation: self.pty_generation,
            foreground_pgid: self.foreground_pgid,
            keeper_incarnation: self.keeper_incarnation,
            observed_watermark: self.applied_watermark,
        }
    }

    /// Change foreground job (`fos-oc23`): bumps `pty_generation` atomically so any
    /// in-flight authorization minted for the previous job is rejected before enqueue!
    pub fn set_foreground_pgid(
        &mut self,
        keeper_incarnation: u64,
        new_pgid: u64,
    ) -> Result<ControllerToken, PtyError> {
        if keeper_incarnation != self.keeper_incarnation {
            return Err(PtyError::DisplacedKeeperIncarnation {
                active_incarnation: self.keeper_incarnation,
                observed_incarnation: keeper_incarnation,
            });
        }
        self.foreground_pgid = new_pgid;
        self.pty_generation = self.pty_generation.saturating_add(1);
        Ok(self.current_token())
    }

    /// Update live termios (e.g., custom `VINTR` byte) as current keeper (`fos-swtr`).
    pub fn set_termios(
        &mut self,
        keeper_incarnation: u64,
        new_termios: TermiosState,
    ) -> Result<(), PtyError> {
        if keeper_incarnation != self.keeper_incarnation {
            return Err(PtyError::DisplacedKeeperIncarnation {
                active_incarnation: self.keeper_incarnation,
                observed_incarnation: keeper_incarnation,
            });
        }
        self.termios = new_termios;
        self.applied_watermark = self.applied_watermark.saturating_add(1);
        Ok(())
    }

    /// Buffer a mode change right before guardian takeover/restart (`fos-khqf`):
    /// conditional input MUST be withheld until replay catches up and revalidates the watermark!
    pub fn buffer_mode_change_and_begin_takeover(&mut self, next_termios: TermiosState) -> u64 {
        let required = self
            .pending_mode_change_watermark
            .unwrap_or(self.applied_watermark)
            .saturating_add(1);
        self.pending_mode_change_watermark = Some(required);
        self.guardian_replaying = true;
        self.termios = next_termios;
        required
    }

    /// Finish guardian replay and advance `applied_watermark` so revalidated input can proceed.
    pub fn complete_guardian_replay(&mut self) -> u64 {
        if let Some(req) = self.pending_mode_change_watermark.take() {
            self.applied_watermark = req;
        }
        self.guardian_replaying = false;
        self.applied_watermark
    }

    /// Race keeper rebinds after supervisor loss (`fos-nykv`): admits strictly ONE new
    /// monotonically increasing incarnation (CAS on expected prior incarnation), displacing
    /// any losing racer or old keeper!
    pub fn rebind_keeper(&mut self, expected_prior_incarnation: u64) -> Result<u64, PtyError> {
        if expected_prior_incarnation != self.keeper_incarnation {
            return Err(PtyError::DisplacedKeeperIncarnation {
                active_incarnation: self.keeper_incarnation,
                observed_incarnation: expected_prior_incarnation,
            });
        }
        self.keeper_incarnation = self.keeper_incarnation.saturating_add(1);
        Ok(self.keeper_incarnation)
    }

    /// Enqueue conditional input atomically under `token`:
    /// - Rejects stale controller/foreground generation (`fos-oc23`)
    /// - Rejects displaced keeper incarnation (`fos-nykv`)
    /// - Withholds input if guardian replay watermark has not caught up (`fos-khqf`)
    /// - Requires `has_signal_authority` if payload contains live `termios.vintr_byte` (`fos-swtr`)
    /// - Reserves full echo headroom atomically before admitting ANY byte (`fos-swtr`)
    /// - Supports simulated interruption after `interrupt_after_bytes` (`fos-po8f`), recording
    ///   exact `DurablePrefix` (exit 10) and rejecting redelivery after `retire_input_slot`!
    pub fn enqueue_input(
        &mut self,
        op_key: &str,
        token: ControllerToken,
        payload: &[u8],
        has_signal_authority: bool,
        interrupt_after_bytes: Option<usize>,
    ) -> Result<InputStatusRecord, PtyError> {
        // 1. Keeper incarnation check FIRST (`fos-nykv`) so displaced keepers cannot spoof or replay!
        if token.keeper_incarnation != self.keeper_incarnation {
            return Err(PtyError::DisplacedKeeperIncarnation {
                active_incarnation: self.keeper_incarnation,
                observed_incarnation: token.keeper_incarnation,
            });
        }

        // 2. Check per-slot retired / duplicate op_key (`fos-po8f`)
        if op_key.is_empty() {
            return Err(PtyError::InputSlotBusy);
        }
        if let Some(existing) = self.ops_by_key.get(op_key) {
            if existing.retired {
                return Err(PtyError::OperationRetiredNoRedelivery {
                    op_key: op_key.to_string(),
                    seq: existing.seq,
                });
            }
            if self
                .op_payloads
                .get(op_key)
                .is_some_and(|orig| orig.as_slice() != payload)
            {
                return Err(PtyError::InputSlotBusy);
            }
            return Ok(existing.clone());
        }

        // 3. Foreground controller & PTY generation check (`fos-oc23`)
        if token.pty_generation != self.pty_generation
            || token.foreground_pgid != self.foreground_pgid
        {
            return Err(PtyError::StaleControllerGeneration {
                expected_pty_gen: self.pty_generation,
                expected_pgid: self.foreground_pgid,
                observed_pty_gen: token.pty_generation,
                observed_pgid: token.foreground_pgid,
            });
        }

        // 4. Buffered mode-change / guardian replay watermark check (`fos-khqf`)
        if self.guardian_replaying
            || self
                .pending_mode_change_watermark
                .is_some_and(|req| token.observed_watermark < req)
            || token.observed_watermark != self.applied_watermark
        {
            let req = self
                .pending_mode_change_watermark
                .unwrap_or(self.applied_watermark);
            return Err(PtyError::WithheldPendingWatermark {
                required_watermark: req,
                observed_watermark: token.observed_watermark,
            });
        }

        // 5. Custom VINTR inside paste requires explicit signal authority (`fos-swtr`)
        let contains_vintr = payload.contains(&self.termios.vintr_byte);
        if contains_vintr && !has_signal_authority {
            return Err(PtyError::SignalAuthorityRequired {
                vintr_byte: self.termios.vintr_byte,
            });
        }

        // 6. Atomic echo-headroom reservation BEFORE admitting any byte (`fos-swtr`)
        let admit_len = interrupt_after_bytes
            .map_or(payload.len(), |cut| cut.min(payload.len()));
        if self.termios.echo {
            let needed = payload.len(); // reserve full atomic write headroom!
            let available = self.echo_capacity.saturating_sub(self.echo_used);
            if needed > available {
                return Err(PtyError::EchoHeadroomExhausted { needed, available });
            }
            self.echo_used += admit_len;
        }

        // 7. Commit admitted bytes (full or exact durable prefix on interruption)
        let admitted = &payload[..admit_len];
        self.delivered_by_pgid
            .entry(self.foreground_pgid)
            .or_default()
            .extend_from_slice(admitted);
        if contains_vintr && admitted.contains(&self.termios.vintr_byte) {
            self.signals_delivered
                .push((self.foreground_pgid, self.termios.vintr_byte));
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let disposition = if admit_len < payload.len() {
            InputDisposition::DurablePrefix {
                accepted_bytes: admit_len,
                exit_code: 10,
            }
        } else {
            InputDisposition::DurableFull {
                accepted_bytes: admit_len,
            }
        };
        let rec = InputStatusRecord {
            op_key: op_key.to_string(),
            seq,
            epoch: self.keeper_incarnation,
            disposition,
            retired: false,
        };
        self.ops_by_key.insert(op_key.to_string(), rec.clone());
        self.op_payloads.insert(op_key.to_string(), payload.to_vec());
        Ok(rec)
    }

    /// Query original operation status across keeper/guardian rebinds (`fos-po8f`).
    pub fn pty_input_status(&self, op_key: &str) -> Option<InputStatusRecord> {
        self.ops_by_key.get(op_key).cloned()
    }

    /// Retire an input slot cleanly (`RETIRE_INPUT_SLOT`, `fos-po8f`), preventing any redelivery!
    pub fn retire_input_slot(
        &mut self,
        keeper_incarnation: u64,
        op_key: &str,
    ) -> Result<u64, PtyError> {
        if keeper_incarnation != self.keeper_incarnation {
            return Err(PtyError::DisplacedKeeperIncarnation {
                active_incarnation: self.keeper_incarnation,
                observed_incarnation: keeper_incarnation,
            });
        }
        if let Some(rec) = self.ops_by_key.get_mut(op_key) {
            rec.retired = true;
            if rec.seq > self.retired_seq {
                self.retired_seq = rec.seq;
            }
            Ok(rec.seq)
        } else {
            Ok(self.retired_seq)
        }
    }

    pub fn delivered_bytes_for(&self, pgid: u64) -> &[u8] {
        self.delivered_by_pgid
            .get(&pgid)
            .map_or(&[], Vec::as_slice)
    }
}
