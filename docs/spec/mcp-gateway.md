# MCP gateway

## Scope

This specification covers work item `AGT.04`, design decision `DEC-10`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§23.5, Appendix D).

* **Principal:** MCP gateway translating Nerve methods and agent resources into Model Context Protocol tools for harnesses over stdio or Nerve channels with no network listener.
* **Supported increment:** Channel-derived principal identity (zero static tokens), capability-scoped core tool discovery, catalogue search, and invocation across `Core`, `Extended`, and `CompatAlias` tiers, exact envelope equivalence between compatibility aliases and native Nerve methods, flagged tool-result errors (`is_error = true, ok = false`) for method refusals, and protocol-level errors strictly reserved for malformed requests.
* **Exclusions:** Third-party MCP client mode (`UCR-16`), OAuth flows, and networked HTTP/SSE listeners.

## Objects and transitions

* **`McpSession` (bound to caller channel principal & grant mask):**
  * Holds `(principal_id, granted_caps, active)` where `granted_caps` is derived strictly from the channel's live capabilities.
  * `revoke_capability(cap_bit)`: narrows `granted_caps` immediately; all subsequent discovery, catalogue search, and invocation calls observe the narrower scope without stale cached tools.
* **`ToolDescriptor` & `ToolTier`:**
  * `Core`: listed directly in `tools/list` when the caller holds `required_cap`.
  * `Extended`: omitted from `tools/list` to preserve model context; reachable via scoped `catalogue.search` and `catalogue.invoke` only when the caller holds `required_cap`.
  * `CompatAlias { target_method }`: routes compatibility tool names (e.g., `send_message`, `file_reservation_paths`) to the canonical Nerve method (`mail.send`, `lease.acquire`) with identical capability checks and native envelope semantics.
* **`McpResponse`:**
  * `ToolResult { is_error: false, envelope }` for authorized successful calls.
  * `ToolResult { is_error: true, envelope }` (carrying `ok: false` and structured native error code) for method-level failures including capability denials and alias denials.
  * `ProtocolError(ProtocolErrorCode)` strictly for malformed framing, missing required arguments, invalid argument types, or unknown protocol methods.

## Invariants

* **`FOS-INV-02` / `FOS-INV-21` (G1):** A caller without a capability never discovers, searches, or invokes the corresponding tool or alias; every exposed method conforms to the Nerve agent contract envelope; compatibility aliases match native results and refusals bit-for-bit. Enforced by `McpGateway` and checked by `verify_invariants`.

## Failures

* **Removed or missing channel grant (`PermissionDenied`):** Omitted from discovery and catalogue search; direct or alias invocation returns a flagged `ToolResult { is_error: true, ok: false }` carrying the native denial envelope.
* **Malformed request (`InvalidParams` / `MethodNotFound` / `MalformedEnvelope`):** Returns a protocol-level `ProtocolError`, never misclassified as a tool result.
* **Closed session (`SessionClosed`):** Fails closed on all discovery and invocation attempts.

## Nerve interface

* **Caller:** Agent harness running inside a zone (`fos mcp serve`) or native client on a Nerve channel under `Cx`.
* **Rights:** Caller's channel capability mask; no ambient authority or bearer tokens.
* **Effects:** Inherits exact R0–R3 effect class of the invoked underlying Nerve method.
* **Evidence:** Structured per-case records logging `principal_id`, `discovered_count`, `search_count`, `alias_matches_native`, `denial_is_tool_error`, and `malformed_is_protocol_error` with sensitive arguments redacted.

## Lab scenarios

Executed via `fos-nucleus-region agt04` and orchestrated by `scripts/test_agt04_e2e.py` (`Simulated` embedding):

* **`fos-jaz`:** Remove a channel grant and verify discovery (`tools/list`), catalogue search, and invocation (including extended and alias paths) all respect the narrower scope.
* **`fos-mz6`:** Exercise an alias denial and a malformed request; verify ONLY the denial returns a flagged tool result carrying the native error envelope matching the native method denial, while the malformed request returns a protocol-level error.
* **`fos-h1h`:** Integrated E2E reconciliation joining both unit rows, resource scoping, and clean-fixture replay.

## Open questions

* **Owner (`UCR-16`):** Client-mode MCP conformance for third-party servers is deferred to `UCR-16` / `AGT.11`; G1 server-mode gateway enforces strict capability scoping and envelope equivalence.
