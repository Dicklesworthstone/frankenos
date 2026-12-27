# MCP gateway

## Scope

This specification covers work item `AGT.04`, design decision `DEC-11`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§23.5, Appendix D).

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

### Hosted channel (`fos-vcejd`, `fos-du69l.1`)

Each accepted profile-private Unix stream owns one session. The stateful
`initialize` / `notifications/initialized` handshake supports MCP `2024-11-05`,
`2025-06-18`, and `2025-11-25` (requiring `initialize` and the one-way
`notifications/initialized` on that stream before tool traffic). Any other
well-formed version text (such as `2025-03-26` or a newer draft) receives a
result naming the newest supported handshake version (`2025-11-25`) so the
client can decide whether to proceed; a missing, empty, non-text, or malformed
`protocolVersion` stays `-32602`. MCP `2026-07-28` is stateless: clients carry
`_meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"` and object
`_meta["io.modelcontextprotocol/clientCapabilities"]` (optional `clientInfo`,
optional `_meta["fos/session"]`) on every request (`-32602` if required `_meta`
fields are missing or invalid) and MAY call `server/discover` first
but are not required to—any valid `2026-07-28` request is served directly as
the first line on a channel with the same session checks as `server/discover`.
Removed legacy methods carrying `2026-07-28` `_meta` (including `initialize`
and `ping`) return `-32601` (`Method not found`).
`server/discover` (`supportedVersions`) and unsupported-version errors
(`-32022` `UnsupportedProtocolVersionError` with
`data: {"supported": ["2026-07-28"], "requested": "<ver>"}`) list only
`["2026-07-28"]` because `2024-11-05`, `2025-06-18`, and `2025-11-25` require
the stateful `initialize` / `notifications/initialized` handshake and cannot be
used via per-request `_meta["io.modelcontextprotocol/protocolVersion"]`. Every
`2026-07-28` result includes `_meta["io.modelcontextprotocol/serverInfo"]`
(`{"name": "hosted-plane", "version": "..."}`) alongside any `fos/op_id`.
Reject mixed dialects (including `2026-07-28` metadata on a session opened with
`initialize`), requests with no `_meta["io.modelcontextprotocol/protocolVersion"]`
before `initialize`, malformed IDs, oversized or incomplete lines, and authority
fields supplied by the peer. Preserve string and integer IDs. A disconnect ends
that session and never replays a call.

Protocol differences across `2024-11-05`, `2025-06-18`, and `2025-11-25`:

* **Batches:** JSON-RPC batch arrays are rejected (`-32600`). `2025-03-26` is
  not negotiated directly because it introduced JSON-RPC batching, which
  `2025-06-18` removed again.
* **`structuredContent` and `outputSchema`:** Every `tools/call` result carries
  both `structuredContent` (the JSON envelope object) and a backwards-compatible
  `content` text block with the same wire JSON (`2025-06-18` / `2025-11-25`).
  Optional `outputSchema` is omitted because refusals carry the error envelope
  instead of method data.
* **Tool names:** All tool names are `fos_<wire>` (`<= 48` ASCII `[a-z0-9_]`
  characters, unique), conforming to `2025-11-25` (SEP-986).
* **`_meta` keys:** `fos/session`, `fos/op_id`, `fos/deadline_ms`, and
  `fos/method` follow the `2025-06-18` / `2025-11-25` `<prefix>/<name>` grammar
  and do not use reserved `mcp` or `modelcontextprotocol` prefixes.
* **Cancellation:** `notifications/cancelled` requires `requestId` (string or
  integer) for non-task requests, ignores unknown or malformed notifications,
  and never cancels `initialize` or `server/discover`. Experimental `tasks` are
  not advertised in `capabilities`.
* **Invalid input errors:** Malformed JSON-RPC or `CallToolRequest` frames
  return `-32602`. Argument validation failures on authenticated session tool
  calls return a flagged tool execution error (`isError: true`,
  `INVALID_ARGUMENT` envelope) for model self-correction (`2025-11-25`
  SEP-1303); structural parameter errors on `fos_catalogue_search` and the
  observer `fos_workspace_situation` path stay `-32602`.
* **Stdio bridge:** `serve_stdio` stores the `protocolVersion` returned by the
  server in `initialize` and replays that negotiated version on every new
  per-request channel. On stateless `2026-07-28` requests sent without a prior
  `server/discover` opening, the bridge still injects `fos/session` and
  `fos/op_id` into `_meta` and forwards cancellations with a versioned barrier
  `ping`. End of standard input is the bridge's only disconnect signal; a call
  already under way runs to its own deadline or cancellation rather than polling
  standard output, so one-shot piped clients (such as
  `echo … | hosted-plane mcp-stdio`) always receive their final reply.

**A channel with a session** (`fos-zckc7.6`) has the tools of its agent. The
handshake presents the name and the secret of a session of `nerve.sock` in
`_meta["fos/session"]`, and the server checks both again for every request.
So a channel ends with its session, and one session cannot use the name of
another. A call goes the way of a request on `nerve.sock`: the same
arguments, effect class, approvals, operation log and envelope.

* `tools/list` has the methods with `tier core` in `nerve/*.nerve`, because a
  harness shows every listed tool to its model. The tool
  `fos_catalogue_search` finds all methods by words, 20 at a time, and
  `fos_catalogue_invoke` calls one by its name. Neither shows a method that
  only a person may call (`approval.vote`) or that is always refused.
* A tool has the wire name of its method with `fos_` before it and `_` for
  `.` and `-`. `_meta["fos/method"]` has the wire name itself.
* A tool that takes a secret marks that field `writeOnly`, and its description
  says that the client may keep the arguments of its calls (`fos-zckc7.21`).
  The gateway cannot prevent that. A command reads a secret from its input.
* A refusal of a method is a result with `isError` and its envelope in
  `structuredContent`. Protocol errors are for malformed requests and for a
  handshake with a session that is unknown, ended or expired.
* `_meta["fos/deadline_ms"]` says how long the client waits, as
  [hosted-plane.md](hosted-plane.md) defines it (`fos-zckc7.4`).
* `_meta["fos/op_id"]` names the operation, in a call and in its result. A
  call without one gets the name that `fos` would give it: from the
  principal, the method and the idempotency key, or else a random one.

`fos mcp serve --profile DIR --actor NAME` starts such a gateway on standard
input and output. It introduces the session as every `fos` command does and
hands the secret to its child in the environment. The harness never sees it.
Each request has a channel of its own that repeats the handshake, because a
harness can be silent for hours and the server has 16 channels at most. When
the server is away, a request waits for up to five seconds and is then
refused as not sent. When a reply is lost, the harness gets an error with the
name of the operation, to ask `fos_op_reconcile` about. It never repeats a
call itself.

**A channel without a session** gets only the bound workspace's
R0 situation report under `hosted.observer`. Without a workspace it gets
no tools and no resources. Serve the validated `fos.workspace@3` core descriptor from
`nervec`, accepting only the channel-local handle `bound`. Project the
declared fields and encode wide counters as decimal strings. Neither the
workspace path nor private lease and budget records belong in this report.
Check the grant again on invocation, including when using a hosted method
name directly. A connection number is for correlation only and cannot be
presented to the gateway to obtain rights.

**Resources** (`resources` in `capabilities`, `resources/list`,
`resources/templates/list`, `resources/read`): a resource is another path to an
R0 method, using the same session, rights, capability, and untrusted-text
marking (`reply::mark_texts`) checks and returning the same canonical envelope
as `text` (`application/json`):

* `fos://workspace/bound/situation`: the bound workspace's situation capsule,
  routed through `workspace.situation` (on an authenticated session) or the
  nine-field observer projection (on a channel without a session). Omitted from
  `resources/list` and refused as not found whenever no initialized workspace
  is bound.
* `fos://session/{principal}/journal` (template
  `fos://session/{principal}/journal`): the calling session's own redacted
  journal, routed through `session.replay`. `{principal}` is percent-encoded
  with uppercase `%XX` for every byte outside RFC 3986 `unreserved`
  (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), matching RFC 6570 simple
  expansion; malformed escapes and non-canonical spellings return not-found so
  each journal has one canonical URI. Only advertised on channels with an
  active session. Asking for another principal's journal yields the exact same
  not-found error (`-32002`, or `-32602` on `2026-07-28`, carrying
  `data: {"uri": "<requested>"}`) as asking for a
  missing URI, without disclosing whether that principal exists. After
  `session.end` or expiry, all resource methods fail closed with `-32600`.
* **Mail threads are intentionally omitted** from resources and templates: the
  hosted plane keeps no readable mailbox yet (`fos-lvb12.1`, `fos-3a9uy`), so
  no mail resource is listed or invented.

The Hosted control uses two simultaneous connections, attempts to call
before initialization, tries a forged principal and a hidden mutator,
and checks discovery and a successful read against the workspace. It also
checks a second profile without that grant. `scripts/test_fos_plane_e2e.py`
makes the same calls of every method on `nerve.sock`, as `fos` commands and
as tools, and compares each result. It has 24 harnesses open at once while
the server starts again, and tries a forged and an ended session and a tool
that nobody defined. FastMCP is an external client until its dependency
closure is admitted. This does not qualify native transport or client OAuth.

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
