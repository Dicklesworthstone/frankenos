//! `NET.13 G2` (`fos-hgu6q`: `fos-jgdi`, `fos-m5jx`, `fos-6647`):
//! Model-provider adapter in the egress broker — reserve-then-settle token metering,
//! retained reservation on interrupted streams refusing unfunded continuations before
//! transmission, prohibited server-side state rejection, pinned wire-profile field
//! validation, and cross-scope prompt-cache isolation (`plan §13.8`, `§23`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderWireProfile {
    pub provider_id: String,
    pub allowed_fields: BTreeSet<String>,
    pub prohibited_server_state_fields: BTreeSet<String>,
}

impl ProviderWireProfile {
    pub fn pinned_default(provider_id: &str) -> Self {
        let allowed_fields = [
            "model",
            "messages",
            "max_tokens",
            "stream",
            "temperature",
            "prompt_cache_key",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        let prohibited_server_state_fields = ["store", "previous_response_id", "thread_id", "assistant_id"]
            .into_iter()
            .map(ToString::to_string)
            .collect();
        Self {
            provider_id: provider_id.to_string(),
            allowed_fields,
            prohibited_server_state_fields,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRequest {
    pub stream_id: String,
    pub scope_id: String,
    pub max_reserve_tokens: u64,
    pub fields: BTreeMap<String, String>,
    pub prompt_cache_hint: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamStatus {
    InFlight { reserved_tokens: u64 },
    Settled { input_tokens: u64, output_tokens: u64 },
    UnresolvedInterrupted { reserved_tokens: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelAdapterError {
    ProhibitedServerStateField(String),
    FieldAbsentFromWireProfile(String),
    CrossScopeCacheHintForbidden {
        hint: String,
        owner_scope: String,
        caller_scope: String,
    },
    InsufficientTokenBudget { requested: u64, available: u64 },
    UnfundedContinuationRefused {
        parent_stream: String,
        retained_reservation: u64,
        available_budget: u64,
    },
    UnknownStream(String),
    StreamAlreadyTerminal(String),
}

#[derive(Clone, Debug)]
pub struct ModelProviderAdapter {
    profile: ProviderWireProfile,
    /// Available unreserved token budget per scope.
    scope_available_tokens: BTreeMap<String, u64>,
    /// Currently reserved tokens per scope (includes in-flight AND unresolved interrupted streams!).
    scope_reserved_tokens: BTreeMap<String, u64>,
    /// Settled spent tokens per scope.
    scope_spent_tokens: BTreeMap<String, u64>,
    /// Prompt-cache hint -> owning scope_id (`fos-m5jx`: never shared across scopes!).
    cache_hint_owners: BTreeMap<String, String>,
    streams: BTreeMap<String, (String, StreamStatus)>,
    pub transmitted_requests: u64,
    pub transmitted_continuations: u64,
}

impl ModelProviderAdapter {
    pub fn new(profile: ProviderWireProfile) -> Self {
        Self {
            profile,
            scope_available_tokens: BTreeMap::new(),
            scope_reserved_tokens: BTreeMap::new(),
            scope_spent_tokens: BTreeMap::new(),
            cache_hint_owners: BTreeMap::new(),
            streams: BTreeMap::new(),
            transmitted_requests: 0,
            transmitted_continuations: 0,
        }
    }

    pub fn fund_scope(&mut self, scope_id: &str, tokens: u64) {
        let entry = self
            .scope_available_tokens
            .entry(scope_id.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(tokens);
    }

    fn validate_request(&self, req: &ModelRequest) -> Result<(), ModelAdapterError> {
        for key in req.fields.keys() {
            if self.profile.prohibited_server_state_fields.contains(key) {
                return Err(ModelAdapterError::ProhibitedServerStateField(key.clone()));
            }
            if !self.profile.allowed_fields.contains(key) {
                return Err(ModelAdapterError::FieldAbsentFromWireProfile(key.clone()));
            }
        }
        for hint in req
            .prompt_cache_hint
            .as_deref()
            .into_iter()
            .chain(req.fields.get("prompt_cache_key").map(String::as_str))
        {
            if let Some(owner) = self.cache_hint_owners.get(hint)
                && owner != &req.scope_id
            {
                return Err(ModelAdapterError::CrossScopeCacheHintForbidden {
                    hint: hint.to_string(),
                    owner_scope: owner.clone(),
                    caller_scope: req.scope_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Reserve worst-case token budget BEFORE transmitting the model request (`fos-jgdi`, `fos-m5jx`).
    pub fn start_stream(&mut self, req: &ModelRequest) -> Result<(), ModelAdapterError> {
        self.validate_request(req)?;
        if self.streams.contains_key(&req.stream_id) {
            return Err(ModelAdapterError::StreamAlreadyTerminal(
                req.stream_id.clone(),
            ));
        }
        let avail = self
            .scope_available_tokens
            .get(&req.scope_id)
            .copied()
            .unwrap_or(0);
        if req.max_reserve_tokens == 0 || req.max_reserve_tokens > avail {
            return Err(ModelAdapterError::InsufficientTokenBudget {
                requested: req.max_reserve_tokens,
                available: avail,
            });
        }
        let cur_res = self
            .scope_reserved_tokens
            .get(&req.scope_id)
            .copied()
            .unwrap_or(0);
        let Some(new_res) = cur_res.checked_add(req.max_reserve_tokens) else {
            return Err(ModelAdapterError::InsufficientTokenBudget {
                requested: req.max_reserve_tokens,
                available: avail,
            });
        };
        for hint in req
            .prompt_cache_hint
            .as_deref()
            .into_iter()
            .chain(req.fields.get("prompt_cache_key").map(String::as_str))
        {
            self.cache_hint_owners
                .entry(hint.to_string())
                .or_insert_with(|| req.scope_id.clone());
        }
        self.scope_available_tokens
            .insert(req.scope_id.clone(), avail - req.max_reserve_tokens);
        self.scope_reserved_tokens
            .insert(req.scope_id.clone(), new_res);
        self.streams.insert(
            req.stream_id.clone(),
            (
                req.scope_id.clone(),
                StreamStatus::InFlight {
                    reserved_tokens: req.max_reserve_tokens,
                },
            ),
        );
        self.transmitted_requests += 1;
        Ok(())
    }

    /// Settle a stream once final usage arrives, spending actual tokens and refunding unused reserve.
    pub fn settle_stream(
        &mut self,
        stream_id: &str,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Result<u64, ModelAdapterError> {
        let (scope_id, status) = self
            .streams
            .get(stream_id)
            .cloned()
            .ok_or_else(|| ModelAdapterError::UnknownStream(stream_id.to_string()))?;
        let reserved = match status {
            StreamStatus::InFlight { reserved_tokens }
            | StreamStatus::UnresolvedInterrupted { reserved_tokens } => reserved_tokens,
            StreamStatus::Settled { .. } => {
                return Err(ModelAdapterError::StreamAlreadyTerminal(
                    stream_id.to_string(),
                ));
            }
        };
        let avail_before = self
            .scope_available_tokens
            .get(&scope_id)
            .copied()
            .unwrap_or(0);
        let Some(total) = input_tokens.checked_add(output_tokens) else {
            return Err(ModelAdapterError::InsufficientTokenBudget {
                requested: u64::MAX,
                available: reserved.saturating_add(avail_before),
            });
        };
        let (overrun, refund) = if total > reserved {
            let excess = total - reserved;
            if excess > avail_before {
                return Err(ModelAdapterError::InsufficientTokenBudget {
                    requested: total,
                    available: reserved.saturating_add(avail_before),
                });
            }
            (excess, 0)
        } else {
            (0, reserved - total)
        };
        let cur_spent = self
            .scope_spent_tokens
            .get(&scope_id)
            .copied()
            .unwrap_or(0);
        let Some(new_spent) = cur_spent.checked_add(total) else {
            return Err(ModelAdapterError::InsufficientTokenBudget {
                requested: total,
                available: reserved.saturating_add(avail_before),
            });
        };
        let Some(new_avail) = avail_before
            .checked_sub(overrun)
            .and_then(|v| v.checked_add(refund))
        else {
            return Err(ModelAdapterError::InsufficientTokenBudget {
                requested: total,
                available: reserved.saturating_add(avail_before),
            });
        };
        if let Some(res) = self.scope_reserved_tokens.get_mut(&scope_id) {
            *res = res.saturating_sub(reserved);
        }
        self.scope_spent_tokens.insert(scope_id.clone(), new_spent);
        self.scope_available_tokens
            .insert(scope_id.clone(), new_avail);
        self.streams.insert(
            stream_id.to_string(),
            (
                scope_id,
                StreamStatus::Settled {
                    input_tokens,
                    output_tokens,
                },
            ),
        );
        Ok(refund)
    }

    /// Interrupt a stream BEFORE final usage arrives (`fos-jgdi`):
    /// MUST retain the full unresolved reservation (NEVER speculatively refund!).
    pub fn interrupt_stream_before_usage(&mut self, stream_id: &str) -> Result<u64, ModelAdapterError> {
        let (scope_id, status) = self
            .streams
            .get(stream_id)
            .cloned()
            .ok_or_else(|| ModelAdapterError::UnknownStream(stream_id.to_string()))?;
        let StreamStatus::InFlight { reserved_tokens } = status else {
            return Err(ModelAdapterError::StreamAlreadyTerminal(
                stream_id.to_string(),
            ));
        };
        self.streams.insert(
            stream_id.to_string(),
            (
                scope_id,
                StreamStatus::UnresolvedInterrupted { reserved_tokens },
            ),
        );
        Ok(reserved_tokens)
    }

    /// Attempt to transmit a continuation of an interrupted stream (`fos-jgdi`).
    /// Because the prior stream's unresolved reservation is retained, an unfunded
    /// continuation MUST be refused BEFORE transmission (`transmitted_continuations` unchanged)!
    pub fn continue_interrupted_stream(
        &mut self,
        parent_stream_id: &str,
        continuation_req: &ModelRequest,
    ) -> Result<(), ModelAdapterError> {
        self.validate_request(continuation_req)?;
        let (parent_scope, parent_status) = self
            .streams
            .get(parent_stream_id)
            .cloned()
            .ok_or_else(|| ModelAdapterError::UnknownStream(parent_stream_id.to_string()))?;
        let avail = self
            .scope_available_tokens
            .get(&parent_scope)
            .copied()
            .unwrap_or(0);
        let retained = match parent_status {
            StreamStatus::InFlight { reserved_tokens } => {
                return Err(ModelAdapterError::UnfundedContinuationRefused {
                    parent_stream: parent_stream_id.to_string(),
                    retained_reservation: reserved_tokens,
                    available_budget: avail,
                });
            }
            StreamStatus::UnresolvedInterrupted { reserved_tokens } => reserved_tokens,
            StreamStatus::Settled { .. } => 0,
        };
        if continuation_req.scope_id != parent_scope {
            return Err(ModelAdapterError::UnfundedContinuationRefused {
                parent_stream: parent_stream_id.to_string(),
                retained_reservation: retained,
                available_budget: 0,
            });
        }
        if continuation_req.max_reserve_tokens == 0 || continuation_req.max_reserve_tokens > avail {
            return Err(ModelAdapterError::UnfundedContinuationRefused {
                parent_stream: parent_stream_id.to_string(),
                retained_reservation: retained,
                available_budget: avail,
            });
        }
        self.start_stream(continuation_req)?;
        self.transmitted_continuations += 1;
        Ok(())
    }

    pub fn available_tokens(&self, scope_id: &str) -> u64 {
        self.scope_available_tokens.get(scope_id).copied().unwrap_or(0)
    }

    pub fn reserved_tokens(&self, scope_id: &str) -> u64 {
        self.scope_reserved_tokens.get(scope_id).copied().unwrap_or(0)
    }

    pub fn spent_tokens(&self, scope_id: &str) -> u64 {
        self.scope_spent_tokens.get(scope_id).copied().unwrap_or(0)
    }

    pub fn stream_status(&self, stream_id: &str) -> Option<StreamStatus> {
        self.streams.get(stream_id).map(|(_, st)| *st)
    }
}
