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

Each accepted profile-private Unix stream starts in `Session::New`. The
stateful `initialize` / `notifications/initialized` handshake supports MCP
`2024-11-05`, `2025-06-18`, and `2025-11-25` (requiring `initialize` and the
one-way `notifications/initialized` on that stream before tool or resource
traffic; between `initialize` and `notifications/initialized`, legacy `ping`
is answered with `{}` while all other non-`initialized` requests stay refused
with `-32600`). Any other well-formed version text (such as `2025-03-26`,
`1900-01-01`, or a newer draft) receives a result naming the newest supported
handshake version (`2025-11-25`) so the client can decide whether to proceed;
a missing, empty, non-text, or malformed `protocolVersion` stays `-32602`.

MCP `2026-07-28` is strictly stateless: **every `2026-07-28` request stands
alone, takes its protocol version, capabilities, and identity solely from its
own `_meta`, and leaves nothing on the connection.** Clients carry
`_meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"` and object
`_meta["io.modelcontextprotocol/clientCapabilities"]` (with optional
`_meta["io.modelcontextprotocol/clientInfo"]` and optional
`_meta["fos/session"]`) on every request (`-32602` if `protocolVersion` is
malformed or `clientCapabilities` is missing or not an object; missing or
non-object `clientCapabilities` is rejected before allocating an `op_id` or
queueing on the turn lock, so it never turns into `DEADLINE_EXCEEDED`). Optional
`clientInfo` is unused by the gateway, so a missing or malformed value is
ignored rather than rejected. Without `_meta["fos/session"]` in its own
`_meta`, a `2026-07-28` request always runs as an observer regardless of
earlier requests on the same socket. Clients MAY call `server/discover` first
but are not required to—any valid `2026-07-28` request is served directly on a
`Session::New` channel without mutating connection state. Because `2026-07-28`
requests leave nothing on the connection, sending a legacy `initialize` after
`2026-07-28` requests (including `server/discover`) opens a stateful legacy
session on both the direct socket and the stdio bridge. The reverse direction
stays refused: once `initialize` has opened a legacy session (`Initializing`
or `Ready`), any request carrying `_meta["io.modelcontextprotocol/protocolVersion"]`
or `server/discover` is refused with `-32600`. Removed legacy methods carrying
`2026-07-28` `_meta` (including `initialize` and `ping`) return `-32601`
(`Method not found`). `server/discover` (`supportedVersions`) and
unsupported-version errors (`-32022` `UnsupportedProtocolVersionError` with
`data: {"supported": ["2026-07-28"], "requested": "<ver>"}`) list only
`["2026-07-28"]` because `2024-11-05`, `2025-06-18`, and `2025-11-25` require
the stateful `initialize` / `notifications/initialized` handshake and cannot be
used via per-request `_meta["io.modelcontextprotocol/protocolVersion"]`. Every
`2026-07-28` result includes `_meta["io.modelcontextprotocol/serverInfo"]`
(`{"name": "hosted-plane", "version": "..."}`) alongside any `fos/op_id`.
Reject requests with no `_meta["io.modelcontextprotocol/protocolVersion"]`
before `initialize` (`-32600`), malformed IDs, oversized or incomplete lines,
and authority fields supplied by the peer. Preserve string and integer IDs;
avoiding reuse of completed request IDs within a session is the client's duty,
and the server does not retain completed request IDs for duplicate detection.
A disconnect ends that session and never replays a call.

Protocol differences across `2024-11-05`, `2025-06-18`, `2025-11-25`, and `2026-07-28`:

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
  `fos/method` follow the `<prefix>/<name>` grammar using the gateway's `fos/`
  prefix rather than a reverse-DNS prefix, and do not use reserved `mcp` or
  `modelcontextprotocol` prefixes.
* **Cancellation:** `notifications/cancelled` requires `requestId` (string or
  integer) for non-task requests, ignores unknown or malformed notifications,
  and never cancels `initialize` or `server/discover`. Experimental `tasks` are
  not advertised in `capabilities`.
* **Unknown tools and invalid input errors:** In all versions, calling a tool
  name that does not exist (neither `fos_catalogue_search` /
  `fos_catalogue_invoke`, a method defined in `nerve/`, nor a §23.7
  compatibility alias in `COMPAT_ALIASES`) returns JSON-RPC protocol error
  `-32602`; calling a defined tool or compatibility alias that the channel or
  caller may not use (such as a mutator or compatibility alias on an observer
  channel, or `fos_approval_vote` on an agent channel) returns a flagged tool
  execution error (`isError: true` carrying the native refusal envelope), since
  `nerve/` and compatibility names are public. Calling a compatibility alias
  whose target Nerve method does not exist yet on the hosted plane returns a
  flagged tool execution error (`isError: true`, `COMPAT_ALIAS_UNSUPPORTED`,
  exit class `unsupported` / 15) naming both the alias and the target method.
  Malformed JSON-RPC or `CallToolRequest` frames return `-32602`. Argument
  validation failures on authenticated session tool calls (including an unknown
  method name passed inside `fos_catalogue_invoke` or an unhonourable legacy
  argument on a live compatibility alias) return a flagged tool execution error
  (`isError: true`, `INVALID_ARGUMENT` or `UNKNOWN_METHOD` envelope) for model
  self-correction (`2025-11-25` SEP-1303); structural parameter errors on
  `fos_catalogue_search` and the observer `fos_workspace_situation` path stay
  `-32602`.
* **Stdio bridge:** `serve_stdio` stores the `protocolVersion` returned by the
  server in legacy `initialize` (stripping `fos/deadline_ms` so an opening
  deadline is never replayed on reconnect) and keeps at most one valid
  `notifications/initialized`, replaying `[initialize,
  notifications/initialized]` on each new per-request channel. It does **not**
  save or replay `server/discover` on reconnect: every `2026-07-28` request
  opens a fresh channel without remembered discovery, and the bridge attaches
  `fos/session` (when `--actor` is set) and `fos/op_id` directly to a stateless
  request's `_meta` only when `_meta["io.modelcontextprotocol/protocolVersion"]`
  names a served stateless version (`2026-07-28`). When forwarding `notifications/cancelled` for
  an in-flight `2026-07-28` request, the bridge sends an internal versioned
  barrier `ping` on the private server Unix socket so `fast_ping` answers
  `-32601` (`Method not found`) immediately to confirm cancellation drained;
  the bridge consumes that barrier reply internally and never emits it on
  stdio. End of standard input is the bridge's only disconnect signal; a call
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
  only a person may call (`approval.vote`) or that is always refused, and
  neither lists `CompatAlias` names (which stay out of `tools/list` and
  `fos_catalogue_search` to preserve model context). A read-only session
  (`fos-j446s`, [hosted-plane.md](hosted-plane.md)) gets only the methods that
  it may call from both. Any other is refused with `PERMISSION_DENIED`, under
  its own name and under a compatibility alias.
* **Compatibility aliases (`CompatAlias`, plan §23.7, `fos-lvb12.1`):** Every
  row in `migration::COMPAT_ALIASES` is recognized on `tools/call` (directly or
  via `fos_catalogue_invoke`) over both legacy MCP and `2026-07-28`. On an
  observer channel (no session), every compatibility alias receives the exact
  same `PERMISSION_DENIED` (`isError: true`) refusal as the native tool. On an
  authenticated session:
  * Aliases whose target Nerve method is live (`send_message` -> `mail.send`,
    `reply_message` -> `mail.reply`, `fetch_inbox` -> `mail.inbox`,
    `fetch_inbox_events` -> `mail.events`, `acknowledge_message` -> `mail.ack`,
    `mark_message_read` -> `mail.mark_read`, `search_messages` -> `mail.search`,
    `file_reservation_paths` -> `lease.acquire`, `renew_file_reservations` ->
    `lease.renew`, `release_file_reservations` -> `lease.release`,
    `force_release_file_reservation` -> `lease.revoke`,
    `check_file_reservation_conflicts` -> `lease.check`,
    `acquire_build_slot` -> `slot.acquire`, `renew_build_slot` -> `slot.renew`,
    `release_build_slot` -> `slot.release`,
    `request_contact` -> `mail.contact.request`,
    `respond_contact` -> `mail.contact.respond`,
    `set_contact_policy` -> `mail.contact.policy`,
    `list_contacts` -> `mail.contact.list`, `whois` -> `agent.show`) translate
    arguments
    with identical meaning (`to`
    single-recipient valid principal list -> `recipient`, `body_md` -> `body`,
    `paths` single relative path or subtree `dir` / `dir/**` / `dir/**/*` ->
    `path`, `ttl_seconds` defaulting to `3600` s -> explicit `ttl_ms` with no
    silent clamp against native 1 s–86,400 s bounds, `exclusive: true` accepted,
    `after` non-negative integer cursor -> `after_cursor` on
    `fetch_inbox_events`, cursor/idempotency fields passed through, with
    `send_message` defaulting omitted `idempotency_key` to the call's `op_id`),
    pass universal native arguments (`claim_posture`, `dry_run`) through
    unchanged, and dispatch through the single native `host.answer` path so
    results, refusals, approvals, and stranger visibility match native calls
    bit-for-bit.
  * Legacy arguments that only repeat what already holds on the channel and
    bound workspace are accepted (`sender_name`/`agent_name` equal to the
    channel principal, `project_key` resolving to the served workspace, empty
    lists for `cc`/`bcc`/`attachments`/`attachment_paths`,
    `importance: "normal"`, `false` for `ack_required`/`urgent_only`/
    `unread_only`/`ack_overdue_only`/`mark_read`/`convert_images`/
    `auto_contact_if_blocked`/`broadcast`/`position_now` and `include_bodies` on
    `fetch_inbox_events`, `subject_prefix: "Re:"` on `reply_message`, and `null`
    for `thread_id`/`topic`/`since_ts`/`sender_token`/`reason` and `to` on
    `reply_message`). Any value that would change behaviour — as well as
    `dir/*` (which in Agent Mail matches direct children only; callers must use
    `dir/**` to lease a subtree), empty rests (`/**`, `./**`, `/**/*`, `""`,
    `"."`), non-string entries in `paths`/`to`, multi-recipient/multi-path
    arrays, `exclusive: false`, and arbitrary globs — is refused under the
    argument name the caller sent (`INVALID_ARGUMENT`, `isError: true`,
    `wrote: "none"`), never dropped silently. Identity refusals explain that
    identity comes from the channel session without disclosing whether the named
    principal exists, and `project_key` refusals disclose neither the served
    workspace path nor whether the supplied path exists (plan §23.7).
  * Three old names could change their meaning unseen, so they have rules of
    their own:
    * `renew_file_reservations` and `release_file_reservations` take exactly one
      path in `paths`. Without `paths` the old tools mean every reservation of
      the agent; here that is refused, and so are several paths and
      `file_reservation_ids`. `extend_seconds` (default `1800`) becomes `ttl_ms`.
      The old tool adds it to the end that the reservation has; `lease.renew`
      counts from now, and the lease lasts no longer than the caller's session,
      so the new end can be earlier than the old tool's. `expires_at_ms` in the
      reply is the end that holds.
    * `search_messages` takes one word, or one phrase in double quotes, and looks
      for exactly that text without regard to case, also inside longer words.
      Several words, operators (`AND`, `OR`, `NOT`), `*` and `field:` are refused
      under `query`: as plain text they would find nothing, and that would read
      as "there is no such letter". Hits come newest first; `ranking` other than
      `"recency"`, `offset` other than `0` and every filter (`sender`,
      `importance`, `thread_id`, dates and the like) are refused by name.
      `cursor` takes `next_cursor` of the last answer. Without
      `include_body_md: true` the hits have no bodies.
    * `check_file_reservation_conflicts` takes the `paths` of `lease.check`, each
      read by the rule for `file_reservation_paths`.
    * `set_contact_policy`, `request_contact`, `respond_contact`, and
      `list_contacts` map onto `mail.contact.policy`, `mail.contact.request`,
      `mail.contact.respond`, and `mail.contact.list`. Caller identity comes
      from the channel session (`agent_name`, `from_agent` on
      `request_contact`, `to_agent` on `respond_contact` must match the caller
      or be omitted), `project_key`/`to_project`/`from_project` must match the
      served workspace, `register_if_missing` accepts only `false`/`null`,
      cross-project targets (`project:...` or `#`), `ttl_seconds`, `program`,
      `model`, and `task_description` are refused by name, and `list_contacts`
      enforces canonical decimal `u64` cursors matching `mail.contact.list`.
    * `whois` maps onto `agent.show` (`agent_name` -> `name`). `project_key`
      must match the workspace served by this plane if supplied;
      `include_recent_commits: false` (or null/omitted) is accepted, while
      `include_recent_commits: true` and any non-null `commit_limit` are refused
      by name because this plane keeps no commits. `agent.show` returns only
      public profile fields that `atlas.query` already shows to the same caller
      (`name`, `live`, newest session `session_id`/`alias`/`zone_id`/`posture`,
      and bounded 50-row lists with `shown`/`total` for live leases without
      `reason` and the build slots it takes up). `live` says that the session
      has neither ended nor expired; a clock set back before its start changes
      nothing. A person's session on `oper.sock` is never told, also when it has
      the name of an agent. Names without an agent's session get
      `AGENT_NOT_FOUND`, all alike.
  * `fos_catalogue_invoke` treats `arguments: null` as `{}` for both native
    methods and compatibility aliases, and returns `INVALID_ARGUMENT` for any
    other non-object `arguments` (including for non-live aliases). An invalid
    `op_id` (`""` or failing `reply::is_name`) returns `INVALID_ARGUMENT` and is
    never echoed in `_meta["fos/op_id"]`.
  * Aliases whose target Nerve method does not exist yet on the hosted plane
    (`session.start`)
    judge invalid `op_id`, non-object `arguments`, and illegal `claim_posture`
    through the native checks first, and otherwise refuse with `isError: true`,
    `COMPAT_ALIAS_UNSUPPORTED` (`class: "unsupported"`, exit code `15`), naming
    both the legacy alias and the target method. Unknown tool names outside
    every table remain JSON-RPC `-32602`.
* A tool has the wire name of its method with `fos_` before it and `_` for
  `.` and `-`. `_meta["fos/method"]` has the wire name itself.
* A tool that takes a secret marks that field `writeOnly`, and its description
  says that the client may keep the arguments of its calls (`fos-zckc7.21`).
  The gateway cannot prevent that. A command reads a secret from its input.
* A refusal of a defined method or tool is a result with `isError: true` and
  its envelope in `structuredContent`. Protocol errors are for malformed
  requests, unknown tool names (`-32602` in all versions), and a handshake or
  request with a session that is unknown, ended or expired.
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
`nervec`, accepting only the channel-local handle `bound`. Without a handle,
or with `null`, the call means the same workspace. Project the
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
* `fos://mail/threads/{message_id}` (template only): the first page of a mail
  thread, routed through `mail.thread` with its defaults. The address names the
  first letter of the thread that the session can see, so each thread has one.
  The ID of a later letter, of a letter that the session may not see and of one
  that nobody sent get the same not-found error as above. `mail.thread` itself
  takes any letter of the thread, names the first one in `first_message_id` and
  gives the further pages. `resources/list` names no thread: the mailbox can
  hold any number of them. `mail.inbox` and `mail.search` find the letters that
  the session received, and the receipt of `mail.send` names the one it sent.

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
