//! `AGT.04 G1` (`fos-du69l`: `fos-jaz`, `fos-mz6`, `fos-h1h`):
//! MCP gateway: channel-scoped Nerve tool discovery, catalogue search, tiered
//! invocation, compatibility aliases, and strict separation between flagged
//! tool-result denials and protocol-level malformed request errors (`§23.5`,
//! `DEC-10`, `FOS-INV-02`, `FOS-INV-21`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub const CAP_ATLAS_QUERY: u64 = 1 << 0;
pub const CAP_MAIL_SEND: u64 = 1 << 1;
pub const CAP_LEASE_ACQUIRE: u64 = 1 << 2;
pub const CAP_SESSION_READ: u64 = 1 << 3;
pub const CAP_ADMIN_SHUTDOWN: u64 = 1 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolTier {
    Core,
    Extended,
    CompatAlias { target_method_id: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolDef {
    pub tool_id: u32,
    pub method_id: u32,
    pub category_tag: u32,
    pub required_cap: u64,
    pub tier: ToolTier,
    pub requires_non_zero_arg: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeErrorCode {
    None,
    PermissionDenied,
    SessionClosed,
    UnknownMethod,
}

/// Canonical Nerve result envelope (`Appendix D`, `§23.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeEnvelope {
    pub ok: bool,
    pub method_id: u32,
    pub principal_id: u64,
    pub error_code: NativeErrorCode,
    pub teaching_hint_id: u16,
    pub result_digest: u64,
}

/// Protocol-level MCP error strictly reserved for malformed requests (`§23.5`, `fos-mz6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpResponse {
    /// Method executed or refused at Nerve layer: failed methods carry `is_error = true` +
    /// structured `NativeEnvelope { ok: false, .. }` (`§23.5`).
    ToolResult {
        is_error: bool,
        envelope: NativeEnvelope,
    },
    /// Malformed MCP wire request: protocol-level error, NEVER a flagged tool result (`fos-mz6`).
    ProtocolError(ProtocolErrorCode),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpCallRequest {
    pub framing_valid: bool,
    pub params_well_typed: bool,
    pub tool_id: u32,
    pub arg_value: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpSession {
    pub session_id: u64,
    pub principal_id: u64,
    pub granted_caps: u64,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayError {
    OutOfMemory,
    InvalidConfig,
    SessionNotFound,
    InvariantViolation(&'static str),
}

/// `AGT.04 G1` Capability-Scoped MCP Gateway (`§23.5`, `FOS-INV-21`).
pub struct McpGateway {
    tools: FallibleVec<ToolDef>,
    sessions: FallibleVec<McpSession>,
    invocations_logged: u64,
}

impl McpGateway {
    pub const fn new() -> Self {
        Self {
            tools: FallibleVec::new(),
            sessions: FallibleVec::new(),
            invocations_logged: 0,
        }
    }

    pub const fn invocations_logged(&self) -> u64 {
        self.invocations_logged
    }

    pub fn register_tool(
        &mut self,
        def: ToolDef,
        budget: &mut AllocBudget,
    ) -> Result<(), GatewayError> {
        if def.tool_id == 0
            || def.method_id == 0
            || self
                .tools
                .as_slice()
                .iter()
                .any(|t| t.tool_id == def.tool_id)
        {
            return Err(GatewayError::InvalidConfig);
        }
        if let ToolTier::CompatAlias { target_method_id } = def.tier {
            let Some(tgt) = self.tools.as_slice().iter().find(|t| {
                t.method_id == target_method_id && !matches!(t.tier, ToolTier::CompatAlias { .. })
            }) else {
                return Err(GatewayError::InvalidConfig);
            };
            if def.required_cap != tgt.required_cap {
                return Err(GatewayError::InvalidConfig);
            }
        } else if self.tools.as_slice().iter().any(|t| {
            t.method_id == def.method_id && !matches!(t.tier, ToolTier::CompatAlias { .. })
        }) {
            return Err(GatewayError::InvalidConfig);
        }
        self.tools
            .try_push(def, budget)
            .map_err(|_| GatewayError::OutOfMemory)
    }

    pub fn open_session(
        &mut self,
        session_id: u64,
        principal_id: u64,
        granted_caps: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GatewayError> {
        if session_id == 0
            || principal_id == 0
            || self
                .sessions
                .as_slice()
                .iter()
                .any(|s| s.session_id == session_id)
        {
            return Err(GatewayError::InvalidConfig);
        }
        self.sessions
            .try_push(
                McpSession {
                    session_id,
                    principal_id,
                    granted_caps,
                    active: true,
                },
                budget,
            )
            .map_err(|_| GatewayError::OutOfMemory)
    }

    /// `fos-jaz`: Narrow a channel's live capability grant; discovery, catalogue search, and
    /// invocation all immediately reflect the narrower scope!
    pub fn revoke_channel_grant(
        &mut self,
        session_id: u64,
        cap_mask: u64,
    ) -> Result<u64, GatewayError> {
        let Some(pos) = self
            .sessions
            .as_slice()
            .iter()
            .position(|s| s.session_id == session_id && s.active)
        else {
            return Err(GatewayError::SessionNotFound);
        };
        let sm = self
            .sessions
            .get_mut(pos)
            .ok_or(GatewayError::SessionNotFound)?;
        sm.granted_caps &= !cap_mask;
        Ok(sm.granted_caps)
    }

    pub fn close_session(&mut self, session_id: u64) -> Result<(), GatewayError> {
        let Some(pos) = self
            .sessions
            .as_slice()
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return Err(GatewayError::SessionNotFound);
        };
        if let Some(sm) = self.sessions.get_mut(pos) {
            sm.active = false;
            sm.granted_caps = 0;
        }
        Ok(())
    }

    fn session(&self, session_id: u64) -> Option<McpSession> {
        self.sessions
            .as_slice()
            .iter()
            .find(|s| s.session_id == session_id)
            .copied()
    }

    fn resolve_target_tool(&self, tool_id: u32) -> Option<(ToolDef, ToolDef)> {
        let called = *self.tools.as_slice().iter().find(|t| t.tool_id == tool_id)?;
        match called.tier {
            ToolTier::CompatAlias { target_method_id } => {
                let target = *self
                    .tools
                    .as_slice()
                    .iter()
                    .find(|t| t.method_id == target_method_id && !matches!(t.tier, ToolTier::CompatAlias { .. }))?;
                Some((called, target))
            }
            ToolTier::Core | ToolTier::Extended => Some((called, called)),
        }
    }

    /// `fos-jaz`: Scoped `tools/list` discovery — returns ONLY `Core` tools authorized by the
    /// caller's current channel capabilities!
    pub fn discover_core_tools(
        &self,
        session_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<u32>, GatewayError> {
        let sess = self
            .session(session_id)
            .filter(|s| s.active)
            .ok_or(GatewayError::SessionNotFound)?;
        let mut out = FallibleVec::new();
        for t in self.tools.as_slice() {
            if t.tier == ToolTier::Core && (sess.granted_caps & t.required_cap) == t.required_cap {
                out.try_push(t.tool_id, budget)
                    .map_err(|_| GatewayError::OutOfMemory)?;
            }
        }
        Ok(out)
    }

    /// `fos-jaz`: Scoped `catalogue.search` — searches `Core` + `Extended` tools matching
    /// `category_tag` strictly within the caller's live channel capabilities!
    pub fn search_catalogue(
        &self,
        session_id: u64,
        category_tag: u32,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<u32>, GatewayError> {
        let sess = self
            .session(session_id)
            .filter(|s| s.active)
            .ok_or(GatewayError::SessionNotFound)?;
        let mut out = FallibleVec::new();
        for t in self.tools.as_slice() {
            if t.category_tag == category_tag
                && !matches!(t.tier, ToolTier::CompatAlias { .. })
                && (sess.granted_caps & t.required_cap) == t.required_cap
            {
                out.try_push(t.tool_id, budget)
                    .map_err(|_| GatewayError::OutOfMemory)?;
            }
        }
        Ok(out)
    }

    /// `fos-jaz` + `fos-mz6`: Execute an MCP tool call (native or compatibility alias).
    /// - Malformed framing / invalid param types / unknown tool -> `McpResponse::ProtocolError`.
    /// - Capability refusal / closed session -> `McpResponse::ToolResult { is_error: true, envelope }`
    ///   matching the canonical native Nerve method envelope BIT-FOR-BIT!
    pub fn invoke_mcp(&mut self, session_id: u64, req: McpCallRequest) -> McpResponse {
        if !req.framing_valid {
            return McpResponse::ProtocolError(ProtocolErrorCode::ParseError);
        }
        if !req.params_well_typed {
            return McpResponse::ProtocolError(ProtocolErrorCode::InvalidParams);
        }
        let Some(sess) = self.session(session_id) else {
            return McpResponse::ProtocolError(ProtocolErrorCode::InvalidRequest);
        };
        self.invocations_logged = self.invocations_logged.saturating_add(1);
        let Some((_called, target)) = self.resolve_target_tool(req.tool_id) else {
            return McpResponse::ProtocolError(ProtocolErrorCode::MethodNotFound);
        };
        if !sess.active {
            return McpResponse::ToolResult {
                is_error: true,
                envelope: NativeEnvelope {
                    ok: false,
                    method_id: target.method_id,
                    principal_id: sess.principal_id,
                    error_code: NativeErrorCode::SessionClosed,
                    teaching_hint_id: 401,
                    result_digest: 0,
                },
            };
        }
        if (sess.granted_caps & target.required_cap) != target.required_cap {
            return McpResponse::ToolResult {
                is_error: true,
                envelope: NativeEnvelope {
                    ok: false,
                    method_id: target.method_id,
                    principal_id: sess.principal_id,
                    error_code: NativeErrorCode::PermissionDenied,
                    teaching_hint_id: 403,
                    result_digest: 0,
                },
            };
        }
        if target.requires_non_zero_arg && req.arg_value == 0 {
            return McpResponse::ProtocolError(ProtocolErrorCode::InvalidParams);
        }
        let digest = req
            .arg_value
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ u64::from(target.method_id)
            ^ sess.principal_id;
        McpResponse::ToolResult {
            is_error: false,
            envelope: NativeEnvelope {
                ok: true,
                method_id: target.method_id,
                principal_id: sess.principal_id,
                error_code: NativeErrorCode::None,
                teaching_hint_id: 0,
                result_digest: digest,
            },
        }
    }

    pub fn verify_invariants(&self) -> Result<(), GatewayError> {
        let tools = self.tools.as_slice();
        for (i, t) in tools.iter().enumerate() {
            if t.tool_id == 0 || t.method_id == 0 {
                return Err(GatewayError::InvariantViolation(
                    "tool registered with zero tool_id or method_id",
                ));
            }
            if let ToolTier::CompatAlias { target_method_id } = t.tier {
                let target = tools
                    .iter()
                    .find(|x| x.method_id == target_method_id && !matches!(x.tier, ToolTier::CompatAlias { .. }));
                let Some(tgt) = target else {
                    return Err(GatewayError::InvariantViolation(
                        "compat alias points to missing native Nerve method",
                    ));
                };
                if t.required_cap != tgt.required_cap {
                    return Err(GatewayError::InvariantViolation(
                        "compat alias capability requirement diverged from native method",
                    ));
                }
            } else if tools[(i + 1)..]
                .iter()
                .any(|x| x.method_id == t.method_id && !matches!(x.tier, ToolTier::CompatAlias { .. }))
            {
                return Err(GatewayError::InvariantViolation(
                    "duplicate native method_id across non-alias tools",
                ));
            }
        }
        for s in self.sessions.as_slice() {
            if !s.active && s.granted_caps != 0 {
                return Err(GatewayError::InvariantViolation(
                    "closed session retained live capabilities",
                ));
            }
        }
        Ok(())
    }
}

impl Default for McpGateway {
    fn default() -> Self {
        Self::new()
    }
}
