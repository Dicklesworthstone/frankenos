# Nerve binding contract

## Scope

AGT.01, AGT.02, AGT.03 and LAB.14 implement §23.2, DEC-87 and Appendix D. Use the D.10 lease service as the first binding. The compiler and its runtime are separate from the G0 model runner.

## Objects and transitions

Bind the client and server contracts, adapters, code and initialization profile. Keep region and payer, visible memory, executable generation and effect authority independent. Resolve a scoped directory capability at acquisition. A keyed revoke under an admin grant advances the fence once. Old writers lose authority at that point. SyncPending can become Ready or Failed. Only a new acquisition can create successor authority.

## Invariants

FOS-INV-21 requires matching IPC, CLI and MCP semantics for results and refusals. FOS-INV-57 requires independent validation of each binding and its restart and cancellation paths. Preserve the complete client-visible history through generated adapters.

## Failures

Reject a stale fence, absent authority or reused key with a changed payload. Cancellation after the fence leaves the mount paying for pending sync. Reconcile a lost reply under the same key without a second fence advance. Unknown data cannot become absence.

On possible dispatch with no trustworthy completion, return 11 with `wrote=unknown`, `retryable=false` and an authorized read-only recovery path. Keep the key out of diagnostics. The caller saves it before submitting. Lost pure reads and transport refusal before submission use 7 with no write. Reserve 6 for budget, 4 for conflict, 5 for denied, 12 for pending and 91 for a genuine challenge. A completed wait for child 91 is still a successful query.

The exit code belongs to the process that hands a reply on. In a reply it follows from `ok` and `error.class` (Appendix D.2), so an envelope has no field for it, and one with a field that D.1 does not know is refused. `nervec judge-replies [--foreign TEXT]... [FILE]` applies the contract kit to the replies of any server, one in each line. It exits 0 when it accepts all of them, 1 when it refuses one, and 2 when there was none to judge. `--foreign` names a text of another principal that no reply may show without its mark (`fos-zckc7.24`).

A warning is a record `{code, message, field?}` about something that went wrong beside an answer that stands, for example that the log did not take the receipt of a change. `fos` passes on the warnings of the plane before its own, in every format. When the peer sends something else as a warning, the caller learns that there was one and not what it said (`fos-zckc7.25`).

The G1 lease service checks the caller's grant before accepting a live acquire or revoke. On every surface, a missing recovery key on an otherwise valid live request returns `MISSING_KEY` (2, `wrote=none`). It consumes neither a lease ID nor a fence. A preview needs no key and creates no recoverable effect.

## Nerve interface

Use D.10 as the source for acquire (R1), list and show (R0) and revoke (R2). Generate the Rust trait and stubs, MCP schema, command surface, reference, contract tests, fuzzer grammar, confused-deputy cases and manifest hash together. Use the same typed caller context on every transport. Names that are Rust keywords are refused, for services too.

The D.2 operation-status query (`lease status --idempotency-key KEY` for acquire) is an R0 lookup on the current authority's operation table. It accepts no mutation arguments. A missing entry cannot dispatch or imply that the original write failed. The G1 sample owns a single session and epoch per service instance. It can preserve the store over a simulated transport restart and fresh Unix connections, with no durability claim across service process loss. Only the transport that ran an operation supplies its embedding.

A `u64` is a JSON string on every wire: its one decimal text without a sign, a leading zero or an exponent, whatever its value is (plan, Appendix D; `fos-zckc7.22`). Many readers take a JSON number for binary64, which is exact only up to 2^53. A `u32` stays a JSON number. The three forms of a call follow the same rule in arguments, replies and the `effect_args` of an approval, so the digest of a request does not depend on its form. A JSON number for a `u64` is refused with `INVALID_ARGUMENT`. `fos` takes the digits as they are typed and refuses 2^64 with exit 2 before it asks the service. The MCP schema of such a field is a string with the pattern `^(0|[1-9][0-9]{0,19})$`. An integer in the evidence of an error is a string as well. What has no type here goes out as a string, except the payload of a log record in `workspace.atlas`, which stays as the log has it. The log itself keeps numbers up to 2^63 - 1. A method that would have to record a larger one refuses it, names it in the evidence and changes nothing. The commands of the `hosted-plane` program and the protocol of the egress broker are not defined in Nerve and do not follow this rule. In generated Rust IPC bindings, `Scalar::int` and `ScalarInt::new` return an `Err` rather than panicking when an integer falls outside `-(2^53 - 1)..=(2^53 - 1)`.

Replies to `dry_run: true` previews use the declared `PreviewReport` record (`{dry_run, effect: RequestedEffect, needs_approval}`), except methods whose own return record declares `dry_run` (such as `AtlasRebuildReport`), so foreign text inside previews is wrapped like everywhere else and typed numbers (such as `u32` `generation` and `Scalar` values in `changes`) stay JSON numbers. Repeated calls returning a stored receipt merge the declared `ReplayFields` record (`op_id`, `replayed`, `effect_repeated`, `request_compared`, `execution_count`, `receipt`), and clients verify those fields alongside the method's declared return type and `Epistemic`/`Untrusted` wrappers. The text that explains such a state (`how` of `Pending` and `Withheld`, `reason` of `Unknown`, `as_of` of `Stale`) says something: `nervec fos` refuses a reply in which it is blank or holds a control character.

The generated socket client (`ipc_binding.rs`) tells five outcomes apart: a reply that names the request; `UnavailableBeforeAdmission`, when nothing was sent; `ReadUnanswered`, when a read got no whole answer and can be repeated; `MismatchedReply`, when the answer to a read names another request or none; and `ReplyLostUnknown` for every change without a verified answer. `principal`, `request_id` and `op_id` must be names (1 to 256 visible ASCII characters), as the plane requires. The test controls of `nervec hosted-sample` and its `status` call are generated for `fos.lease@1` only.

Clients connect to a plane Unix socket by its checked canonical real path. If that real path exceeds `sockaddr_un.sun_path`, both `nervec fos` and `fos-sh` refuse before connecting with `SOCKET_PATH_TOO_LONG` (exit `2`, `usage`, `wrote=none`, `retryable=false`), naming the real path and its exact byte length. Session folders and files created by a client are forced to `0700` and `0600` regardless of `umask`, and the session store directory is re-checked without following symlinks after creation. When the local session directory, lock file, or secret file fails ownership, permission (any group or other bit, `mode & 0o077 != 0`), or file-type checks (such as a symbolic link or FIFO), both `nervec fos` and `fos-sh` refuse before sending any request with `SESSION_STORE_REFUSED` (exit `5`, `denied`, `wrote=none`, `retryable=false`) and put a concrete runnable remediation command with no placeholder path (`chmod 700 …`, `chmod 600 …`, `rm …` for non-lock symlinks/non-directories, or `export FOS_SESSION_DIR="$(mktemp -d)"`) in `error.fix`; refusals on `.lock` never advise removing the lock file. An absent or unreachable plane keeps `TRANSPORT_UNAVAILABLE` / `TRANSPORT_INTERRUPTED` (exit `7`, `retryable=true`).

A parameter that nobody but its caller and the service may see has the type `SecretText` (`fos-zckc7.21`). A method takes at most one, as itself or in an `Option`. The compiler refuses it with `MisplacedSecret` in a record, an error, a list or a reply, and in a method with an idempotency key, because the log keeps a digest of such a request. The generated command reads it on standard input. Its option takes no value: a value is refused with `SECRET_IN_COMMAND` (2, `wrote=none`) and not repeated. The MCP schema marks the field `writeOnly`. No secret is empty: the service refuses such a request before it asks anybody for an approval.

The sample clock starts at the Unix epoch in deterministic transport fixtures. AGT.14 advances it by one second per virtual tick. The foreground session anchors UTC at startup and measures elapsed time monotonically. Only the service controls this clock. Durations must be positive and yield a UTC deadline representable through year 9999, with millisecond precision. At or past the deadline, before any access, advance the fence once and enter SyncPending. Only an explicit successful mount sync releases the subtree. A failed or missing outcome keeps it reserved.

An acquire receipt records the original token and expiry across retries. Check `live_binding` separately at the service cut. A preview, expired lease or revoked lease grants no write, even when status recovers a successful receipt. The sample correlates replies using a digest of the canonical request, including the operation key. Keep that digest private to the transport. It detects mixed replies and provides no peer authentication.

For a foreground development session, start `nervec hosted-sample --serve` with a pipe on stdin. Read the single JSON readiness line and pass its `socket` to `nervec fos --socket PATH` on each call. Close the pipe to end the session. The sample creates a private temporary directory, owns no real files under lease, and accepts just the single CLI sample caller, acquire, status, list, show and revoke preview. It cannot approve a live revoke or complete a mount sync. Only use it as a local fixture. The service does not authenticate the OS user or persist leases between runs.

For G1, `lease list [--holder PRINCIPAL]` and `lease show ID` read the same lease service as acquire. A socket selects that Hosted instance. With no socket the process starts with an empty Simulated service. Only the local read fixture `--sample-leases` supplies example rows. List and show include the core display fields. Each explicit foreign field (`--fields path`, `--fields reason` or both) needs its own selection. Narrow reads withhold holder and selected text, and cannot filter on the concealed holder. A cursor is valid only for the same query, visible result and transport. The sample has no authenticated Hosted causal projection, so it refuses a requested causal cut there.

Discovery and dispatch use one reviewed lease binding. Reject a changed interface major, method set, argument schema, grant or effect before connecting. Only an explicit public local discovery alias can execute a correction. The v1 noun inventory describes planned scope. It grants no access. A CLI lacking a live approval path cannot report a successful R2 fence advance.

The G1 sample models one workspace of literal, component-separated names. Accept nonempty relative paths without dot, parent, empty, control or glob components. A live, syncing or failed reservation covers the named subtree and conflicts with a new reservation of any ancestor. Distinct sibling components may share a byte prefix. A write check needs the holder and the current token together. Only the simulated mount participant can finish a pending handoff. These checks use the identity supplied by the test transport. They give no evidence for peer authentication, filesystem alias resolution or kernel enforcement.

Reject misplaced control fields and missing reasons before accepting a live operation. A success must omit the error field. Refusal data on the sample wire must be null. An unverifiable live completion yields unknown outcome, while an unverifiable read yields unavailable. Encode causal lag as a quoted unsigned decimal, even when the value is small.

For durable G1 recovery and approval-race testing (`fos-j48qh` / `fos-g4bbx`), `nervec hosted-sample --serve` additionally accepts `--store PATH`, `--counter-file PATH`, `--enable-approvals`, `--require-auth`, `--session NAME`, `--extra-session NAME`, `--epoch N`, `--session-secret-file FILE`, `--clock-ms N`, and `--concurrent`. In that configuration, `OperationKey` binds `(principal, session, epoch, interface_major, method, mode, idempotency_key)`, state persists atomically via temp-file + `sync_all()` + rename with SHA-256 checksum validation on load, compaction retains unresolved `SyncPending`/`Failed` fences and unexpired keys, live R2 `revoke` issues a durable challenge (`91`, `wrote=none`, `retryable=false`) approved by a separate `warden(approve)` principal (`nervec approve-challenge`), concurrent continuations serialize so one commits (`effect_dispatches == 1`) while any competing continuation reusing the single-use approval receives `4` (`APPROVAL_ALREADY_CONSUMED`), and every `status` / replay rechecks current authority and withholds `holder`, `path`, and `reason` under narrow clearance. The three generated surfaces (`ipc_binding.rs` compiled Rust IPC client, `nervec mcp-call` JSON-RPC 2.0 against `mcp_tools.json`, and `nervec fos` against `cli_surface.json`) share the same live Hosted server and independent D.2 verifiers (`nervec validate-binding` and `nervec fos-verify-stream`). Real child-process waits (`nervec wait-child`) keep foreign child exit codes (`0/1/11/91/137`, `SIGKILL` signal `9`) and wrapped stdout as data under top-level exit `0`.

## Lab scenarios

### Check the generated command reference

Run `nervec generate nerve/lease.nerve --out BUNDLE` in a fresh directory. Then run `python3 -IB scripts/check_rel08.py check-ref --bin PATH_TO_NERVEC --dir BUNDLE`. The check compares the shipped Markdown and machine-readable commands with the interface. A stale bundle must fail even when its internal hashes still agree.

Generate only into an empty directory, creating each artifact exclusively and the manifest last. Both `verify-bundle` and `verify-wire` require eight ordinary files and matching inventory, interface and source digests. Decode wire schemas from the checked bytes. Internal consistency does not authenticate the source. The independent regeneration check still needs the original interface.

### Try a lease in a fresh Hosted sample

Use the socket from a fresh `hosted-sample --serve` session as `SOCKET`. Set `KEY` to a new private retry key and save it before the write. The first lease ID and fence below are deterministic only in an empty sample. The final command previews a revocation. It leaves the lease unchanged.

```sh
nervec fos --socket "$SOCKET" lease list --format toon
nervec fos --socket "$SOCKET" lease acquire --dir workspace --rel-path src/net --reason FOS-123 --dry-run --format json
nervec fos --socket "$SOCKET" lease acquire --dir workspace --rel-path src/net --reason FOS-123 --idempotency-key "$KEY" --format json
nervec fos --socket "$SOCKET" lease show --id lease-0001 --fields path --format json
nervec fos --socket "$SOCKET" lease revoke --lease lease-0001 --expected-token 9007199254740993 --reason done --dry-run --format json
```

Run `python3 -IB scripts/check_rel08.py check-manual --bin PATH_TO_NERVEC` to execute this block in an isolated sample. The checker closes the owner pipe on completion. For both documentation checks and their negative controls run `python3 -IB scripts/test_rel08_e2e.py --bin PATH_TO_NERVEC`.

Run all four methods on the three surfaces with matching visibility, dry-run and retry keys. Drop a reply at the fence, query by key, observe SyncPending and finally reacquire. Check duplicate suppression separately after recovery. Probe changed inputs, missing keys, stale authority and narrowed grants. Require exactly one effect and no mutation request from the status path. Mutate both generated endpoints to equate pending with ready. An independent checker must still reject the binding. A clean control must progress.

Acquire distinct leases, reconnect for list, then show the second ID. Check exact tokens, missing IDs, stale pages, malformed completions, disclosure under reduced clearance and an unavailable socket. Compare advertised paths with the independently expected methods and arguments at a Unix receiver. No read may submit a mutation.

## Open questions

AGT.01 owns the grammar and encoding details. Refuse unexpressed obligations until both the binding and an independent validator cover them.
