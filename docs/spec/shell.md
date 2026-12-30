# Native Shell Specification (`RUN.01`)

## Scope

- Work item: `RUN.01` (`fos-2bgmd`: `fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`, `fos-x1v6`)
- Decision: `DEC-07` (no C userland; native memory-safe shell with zero external dependencies)
- First gate: `G3` (`plan §26.4`)

This specification defines `fos-sh` (`crates/tools/fos-sh`), the native POSIX-compatible shell
with region-bound pipeline jobs, `.nerve`-generated completion, injection-safe argument quoting,
and secret-redacted Atlas history.

The interactive QEMU demonstration (`fos-uqeza`) is a bounded subset. The
[REL.01 disk](image.md) pins a static Linux-musl multicall program on ext4.
It runs under Graft on the boot CPU. Its guest prompt accepts one printable
ASCII line at a time over port zero of the virtio console. The host owns
terminal editing and optional colour. It forwards complete commands and
displays guest output without evaluating it. No desktop, host shell, or
arbitrary executable loader is required.

## Objects and transitions

- `run primes N` and `run file` launch fresh Linux processes. The former
  counts primes through N. The latter reads the executable from DATA.
- `save NAME TEXT` creates `/data/note-NAME` exclusively, writes a single
  printable line with a trailing newline, syncs it and checks it by reopening.
  Names have 1 to 11 ASCII letters, digits or underscores so the complete
  name fits in a Witness target. Only these notes are visible to `ls`,
  `cat NAME` and `wc NAME`. The count runs in a fresh Linux child and
  uses the same text counts as the host shell. A failed write may have
  reached disk. Never replace or retry it automatically.
- `reboot` drains both jobs and exits. The launcher checks the signed image
  and shutdown markers before starting a fresh QEMU process on the same
  disk with the same pinned slot. It preserves separate logs per boot.
  The new shell uses the checkpoint directories to avoid reusing job IDs.
  Reboot here means a clean restart inside one console invocation. Starting
  the launcher again prepares a new private disk.
- `start`, `ping`, `restart` and `stop` manage a pipe service. Require a
  generation-bound response from the process before announcing readiness.
  Kill and wait for the predecessor before starting its replacement.
- `tree` starts a separate two-stage pipeline. `cancel` closes the job and
  shows the stage and byte reservations returned to the shell. Quit drains
  all jobs. Each child is a leaf owned by this shell. A failed wait retains
  ownership and withholds the refund. Shell reservations measure application
  buffers, independently of kernel page accounting.
- `inspect` reports the shell's live jobs and session, tool grants and
  Warden counters from guest procfs. `witness` reads the actual journal.
  `atlas` reads the replayed projection. `atlas N` queries the guest's
  scoped view at sequence N. The query itself may append a later record.
  Job checkpoints on the disposable DATA volume use a distinct directory
  for each transition. Witness records the filesystem effect. Process
  completion requires a wait result independently of that effect.

- `Word` / `Command` (`src/parser.rs`): recursive-descent POSIX AST covering single/double
  quotes, backslash escapes, arbitrarily nested `$(...)` substitutions containing quoted
  delimiters, pipelines, `&&`/`||`/`;`, `if`/`for`/`while`, functions with `local`, `[[ ... ]]`,
  `set -o pipefail`, and redirections.
- `JobRegion` (`src/job_region.rs`): funded child region owning `StageHandle` slots,
  `PipeSlot` descriptors, and byte/slot reservations across `Open -> CancelRequested ->
  Draining -> Closed`.
- `NerveMethodSpec` / `LineEditor` / `FOS_COMMANDS` (`src/completion.rs`): `FOS_COMMANDS` is the
  single authoritative table of every `fos` command, its accepted options, positional bounds, and
  `--json`/`--require-approval`/`--dry-run`/`--deadline` support. Both `complete_line` and
  `validate_fos_command` (`src/exec.rs`) read this table so completion and execution stay in sync.
  `complete_line` also merges `.nerve` interface specs for subcommand, flag, and reversibility-class
  completions and quotes completed path/argument tokens in POSIX single quotes so accepting a
  completion never splits arguments or executes embedded substitutions.
- `LineEditor::commit_history_to_file` (`src/completion.rs`): writes secret-redacted interactive
  history lines to a real history file with `0o600` permissions on Unix, redacting secrets across
  `fos secret`, `fos crash`, `fos service check-auth`, and `fos identity password-login` even when
  interleaved with `--require-approval`, `--deadline`, `--clearance`, `--dry-run`, or `--key`.
  Every word from the place of the secret on is left out, also behind `--` and redirections, and so
  is what a here-string or a here-document holds. Quoted words and `$(...)` are read as scripts of
  their own.

## Invariants

- `FOS-INV-04` (quiescence): after pipeline completion, mid-pipeline admission failure
  (`fos-owp7`), or `SIGINT` cancellation of a blocked reader (`fos-46tm`), `JobRegion` transitions
  to `Closed` with `active_stages == 0`, `open_pipes == 0`, `active_reservations == 0`, and
  `reserved_bytes == 0`.
- Exact POSIX argument boundaries (`fos-b9yp`): nested command substitutions containing quoted
  delimiters (`|`, `;`, `)`) preserve exact argument boundaries matching `dash`.
- Injection-safe completion (`fos-jqm8`): accepting a completion with whitespace or `$(...)`
  yields one single argument with zero `CmdSubst` nodes and redacts secret tokens in history.
- No `disown` (`plan §7.3`, `§26.4`): running regions never reparent; `disown` fails closed and
  directs callers to `fos run --persist`.
- Structural safety (`C1`, `C2`): `#![forbid(unsafe_code)]`, `[lints.clippy] all = "deny"`, and
  zero external crates.

## Failures

The demo rejects unsupported commands, duplicate starts, out-of-range
numbers and oversized lines before effects. An idle console poll supplies no
command. Consume every complete line in each input buffer exactly once and
retain the remaining fragment. A failed worker exchange removes readiness.
Missing device, journal, authorization, or replay evidence cannot
be reported as a successful operation. Host interruption cannot establish
guest cleanup.

- `ParseError`: unterminated single/double quote, unterminated `$(...)`, empty pipeline stage,
  or unexpected token (exit status `2`).
- `JobError::MemoryBudgetExceeded` / `StageBudgetExceeded` / `PipeBudgetExceeded`: triggers
  immediate `cancel_and_drain()` retiring every previously admitted stage, pipe, and reservation.
- `JobError::WardenApprovalRequired`: refuses `R2`/`R3` commands without Warden approval unless
  invoked in `--dry-run` mode.
- `JobError::DisownForbiddenUsePersistRegion`: fails closed on `disown`.
- `SIGINT` (`128 + 2 = 130`): drains blocked pipeline readers and returns exit `130` matching
  `dash`.
- Unknown or unsupported `fos` options, duplicate or mutually exclusive option groups
  (`-r`/`--recursive`, `--max`/`--max-events`, `--confirm`/`--withhold`), empty `--opt=` values,
  and extra positional arguments: refused centrally from `FOS_COMMANDS` before any plane request
  or local state change, exiting `2`, naming the offending token, and printing the command usage
  line. `--` terminates options on all commands. A command that takes a varying number of words refuses a word
  behind it that is the name of one of its own options (exit `2`); every other command takes it as the word
  that it is, so `fos edit ann -- --cost text` writes the file `--cost`. The agent of `fos edit` and
  `fos edit-status` still has to have the form of a name. Negative integers in numeric positional slots are
  parsed as values without requiring `--`; options may appear before, between, or after positionals.
  A word that looks like an option (`--` and a name) is never the value of the option before it:
  `fos edit … --idem --dry-run` is refused with exit `2`, because taking `--dry-run` as the key would
  turn a preview into a change. `--idem=--dry-run` gives exactly this text as the value.
  `--require-approval <op_id>` is the single approval flag across all approval-gated commands
  (legacy `--approval-op-id` is rejected with exit `2`; `fos situation` forwards it only to
  `capsule.assemble`). `--dry-run` is accepted only on commands whose plane method implements
  preview (`SelfPreview` or `EffectPreview`), sends `dry_run: true`, and refuses with
  `MALFORMED_REPLY` (exit `14`) if the reply omits `dry_run: true` or (for `EffectPreview`) omits
  `needs_approval` or `effect.{method,target}`.
- Negative or contradictory plane/local results never exit `0`: `fos anchor verify` exits `7`
  (`unavailable`) on `outcome: "Unknown"` while preserving the plane's full text (`anchor verify
  id=... outcome=Unknown ...`, filtering `id` and `detail` through `visible()`) or `--json`
  (`ok: true`, keeping raw JSON-escaped strings) reply on `stdout`, fails closed with `14`
  on contradictory `verified: true` with `Unknown` or unrecognized `outcome`, and exits `14` on
  `verified: false`;
  `fos anchor as-of` on `outcome: "Unknown"` preserves the full text or `--json` reply on `stdout`
  and follows `reason_kind`: `UncapturedLiveTable` exits `15` (`unsupported`), `HistoryTruncated`
  and `FutureCut` exit `3` (`not_found`), `LogEndUnsettled` exits `7` (`unavailable`), and any
  other or missing `reason_kind` fails closed with
  `MALFORMED_REPLY` (exit `14`); `fos anchor export-verify` exits `14` if any verification boolean
  is `false`; `fos audit use-cert` and `fos audit non-use-cert` exit `0` on `Verified`, `13`
  (`findings`) on `Refuted`, and `15` (`unsupported`) on `Withheld` (keeping full stdout and rendering
  the plane's `covers` object rather than hardcoded labels), failing closed with `14` on any
  unknown verdict or malformed `covers`. `fos audit checkpoint`, `fos audit use-cert`, and
  `fos audit non-use-cert` accept `--full` to query `oper.sock` as a person at a terminal
  (`TERMINAL_REQUIRED`, exit `5`, without one); without `--full`, a `Withheld` certificate with
  reason `work_of_others_can_be_hidden` adds one short sentence naming `--full` in text mode while
  leaving `--json` unchanged; `fos atlas rebuild` exits `13` (`findings`) on
  `matched_live_cut: false`, with and without `--through` and `--dry-run`, and says whether the view
  was replaced; `fos service restart` prints `active_token=withheld` and exits `0` when the plane
  keeps the new token back; `fos service start`/
  `stop`/`fault`/`restart`/`ping` (`ping_ok: false`, `state != "ready"`, `reaped: false`,
  `reaped_old: false`, `pong: false`) exit `13`
  (`findings`) while preserving the full text (including `pid`/`region`) or `--json` reply on
  `stdout`; `fos exposure status`/`grant` (`conserved: false`), `fos graph query`
  (`reference_equivalent: false`), and `fos crash seal-core` (`plaintext_absent_in_blob: false`)
  exit `14` (`integrity`) while preserving the full text or `--json` reply on `stdout`; `fos crash
  unlock-vault`/`lock-vault` exit `14` (`MALFORMED_REPLY`) if `vault_unlocked` contradicts the
  requested state; `fos fsck`/`sync` exit `13` on `valid: false` without printing `valid`;
  `fos capsule` and `fos situation` exit `13` (`CAPSULE_RECEIPT_FAILED`, showing
  `receipt_verified=false` in text) on `receipt_verified: false`.
  `fos doctor` exits `0` on `overall_status: "passed"`, `13` (`findings`) on `"failed"`, and on
  `"did-not-run"` `10` (`partial`) if at least one check passed and `7` (`unavailable`) if none did,
  while keeping the complete text or `--json` report on `stdout`,
  and fails closed with `MALFORMED_REPLY` (exit `14`) on any unknown `overall_status` or finding
  `status`, and on a report without `logs`. Each log that needs somebody has a line of its own
  (`log=… writable=false`, `lost_refusals=…`, `cut_line=true`). `fos doctor --full`,
  `fos approval list --full` and `fos approval status <op_id> --full` ask on `oper.sock` for what the
  plane keeps from agents. They need a terminal, without one they exit `5` (`TERMINAL_REQUIRED`), and
  a hole in such an answer is a `MALFORMED_REPLY`: a request that somebody made has who asked, its effect,
  how to undo it, its digests, its nonce and its end, and a list for a person counts no request of others.
  A request in an old log can be without its effect (`effect=-`). Without `--full`, `fos doctor` says
  `reads=withheld` for what the plane kept, and `fos approval list` and `fos situation` count the requests
  of others (`others=…`). `fos approval vote` asks nobody about a request with a hole, ends its status
  session before waiting at the terminal so an interrupted prompt never leaves the reviewer's name taken,
  and opens a fresh session for the vote (still repeating the shown digest, undo text, and nonce so a
  request changed during the question is refused). If the un-introduced session loses its reply
  before `session.register` is sent, the vote cannot have been counted and no session can be open,
  so the command returns the transport/deadline/integrity error with `wrote="none"` and `"nothing
  was changed"` (never `OUTCOME_UNKNOWN`) and sends no `session.end`. If `session.register` itself
  loses its reply after dispatch (timeout, cut transport, or malformed reply), a session may remain
  open on the plane, so the command exits `11` (`OUTCOME_UNKNOWN`, `class="unknown_outcome"`,
  `wrote="unknown"`, `retryable=false`), names the transport, deadline, or integrity error while
  still stating that the request itself was not sent though a session may remain open (never
  `"nothing was changed"`), and puts an existing read-only query in `error.fix` (such as
  `fos atlas query --agent <principal> --json`). A person's session is ended only if the plane may have heard its introduction (not
  after `SESSION_UNKNOWN` or a refused introduction), and cleanup after a lost answer keeps the
  caller's deadline instead of waiting for the default deadline.
  `fos approval status` verifies `operation_id`, `effect.details` (when `effect` is present),
  `spent.witness_seq`, and `spent.outcome` (`COMMITTED`/`UNKNOWN`), and has a line `used_by …` for an
  approval that was used. Marked texts (`text_of`) require `state == "Known"`, and reply counters refuse
  negative numbers (exit `14`). If every source answered,
  `fos situation` exits with the code of `fos doctor` and its `--json` reply is `ok: true` with all
  sections, and fails closed with `SESSION_STORE_REFUSED` (exit `5`) on an unsafe local session store
  or `OUTCOME_UNKNOWN` (exit `11`) if `session.register` loses its reply. A report of the doctor without `logs` is a source that failed there. An
  unknown doctor status exits `14` while preserving exit `10` (`PARTIAL_SITUATION`) when any source
  failed or `meta.posture` was omitted (never fabricating `"UNKNOWN"`).
  Missing or wrong-typed required reply fields (including malformed `oci.materialize` replies in
  `fos zone create --image`, malformed `secret.list` rows before `secret.rotate`, missing
  `meta.posture` on `fos atlas`, CLI-echoed fields on `budget carve`/`config rollback`/`crash harvest`,
  unrecognized `config trial-eval` outcomes, malformed `ffsd` watch/lease replies which exit `14`,
  and non-string `missing_prerequisites` or malformed `passed` findings in `fos doctor`) fail
  closed with `MALFORMED_REPLY` / `PROTOCOL_ERROR` (exit `14`). On every read-only command
  (including `fos swarm status`, `fos edit-status`, `fos service list`, `fos atlas`, `fos mail
  inbox`/`events`, `fos situation`, and `fos mcp serve`), any reply that breaks the interface
  contract — `MALFORMED_REPLY`, `MISMATCHED_REQUEST_ID`, invalid JSON, unrecognized `error.class`,
  or an invalid envelope/receipt — fails closed with `integrity` (exit `14`, not retryable), while
  a truncated/cut transport line stays exit `7` (`unavailable`, retryable), a read hitting
  `deadline.patience()` (`TimedOut`/`WouldBlock`) exits `8` (`DEADLINE_EXCEEDED`, class `deadline`),
  and `REQUEST_TOO_LARGE` on `fos mcp serve` exits `2` (`usage`). `fos mcp serve` never emits exit `1`
  (a hosted-plane program that is missing or does not start exits `7`, signal termination keeps `128 + signal`, and a foreign `1` maps to
  `16`). On mutating commands that may have changed state, any
  broken, timed-out, or lost reply after dispatch keeps `OUTCOME_UNKNOWN` (exit `11`, `wrote="unknown"`,
  `retryable=false`) with its recovery queries. Foreign text from the plane, `ffsd`, an image, or a
  file name passes through `visible()` once on its way to the terminal (across every `fos` command,
  zone output, and file builtin stderr), while `--json` output for every command passes through a
  single central emitter that escapes terminal control, bidi, and invisible characters inside JSON
  strings as RFC 8259 `\uXXXX` sequences so parsed JSON values stay identical without leaking raw
  control bytes to a terminal; `fos lease list` reads its path like `text_of` (`state == "Known"`
  only), and `ls`, `stat`, `find`, `wc`, `grep`, and `sha256sum` pass file names through `visible()`
  only when standard output goes directly to a terminal, emitting raw names into pipes, files, and
  `$(...)`.
- Local shell honesty: `zones.state` absence resets in-memory zones; `printf '%d'` fails closed
  with exit `1` on invalid numeric operands; background execution (`&`) anywhere in a script
  (including nested lists, function bodies, untaken branches, and command substitutions) is refused
  with exit `2` before any command executes (open gap, not implemented); `touch` updates both
  access and modification times on host paths via `std::fs::set_times` without opening the path
  (working on files including mode `0444`, directories, and FIFOs without hanging while host-zone
  symlink escapes and dangling symlinks stay refused), updates real modification time on direct
  ext4 volumes without changing any other byte of the inode (`InodeDisk::encode` preserves all
  unknown on-disk inode bytes for 128- and 256-byte inodes; `Ext4Volume::open_bytes` opens only
  256-byte-inode images), and refuses updating existing files on
  `ffsd` with exit `15` (`UNSUPPORTED`). Direct ext4 image sessions lock the image file itself with
  `File::try_lock` (no lock file), re-check the path after acquiring the lock, and refuse any
  second writer or concurrent reader with `IMAGE_BUSY` (exit `4`). The lock ends with the session
  (`File::unlock`), also while a child that was just forked still has the file. `Ext4Volume::create_file`
  creates via a locked temporary file `.fos-image.tmp.PID.N` in the image's parent directory (it
  takes the next `N` if a dead process left that name there, and never touches a file that it did
  not create), writes every block
  with `EXT4_VALID_FS` cleared from byte 0, calls `sync_all`, publishes exclusively with
  `hard_link` (never replacing an existing file, leaving no truncated file on write failure,
  and never exposing a 0-byte file to concurrent openers), and syncs the parent directory. On a
  file system without hard links it creates the image under its own name instead, with its lock and
  never replacing an existing file, so another opener can meet an unfinished image there;
  `--init-root` continues with the session that created a new image with no
  unlocked gap, leaving `EXT4_VALID_FS` cleared on drop if initial setup fails before finishing,
  completes any missing bootstrap entries without overwriting existing ones when reopening an
  existing image that is not marked clean (and restores `EXT4_VALID_FS` on clean close even
  when all bootstrap entries already existed), and opens a clean existing image as it is whatever it
  lacks (`--root-image` never adds bootstrap entries). Direct image opens (`open_file` and
  `open_file_read_only`) open with `O_NONBLOCK` and require a regular file so FIFOs never block.
  `Ext4Volume::mkdir` and `Ext4Volume::rename` refuse `u16` parent directory link-count overflow
  with `EMLINK` before modifying any block. Remounting the same file (comparing device
  and inode regardless of path spelling) reuses the held session without updating the session's
  stored path until the mount succeeds. A writer clears `EXT4_VALID_FS` (`s_state` bit `0x0001` at
  superblock offset `0x3A`) and syncs before its first write, persists each mutation in three
  synced phases — (1) newly allocated data and directory blocks then `sync_all`, (2) metadata in
  ascending block order (superblock, group descriptors, bitmaps, inodes, modified directories) then
  `sync_all`, and (3) zeroes over freed blocks then `sync_all` — and restores `EXT4_VALID_FS` on
  clean close only if every write and `sync_all` succeeded; a session that writes nothing changes
  zero bytes. Each session counts its completed writes and each `Ext4Volume` remembers the count it
  was read at; reads, checks, and writes through a stale handle (including after a refused `sync`)
  are refused before the first byte (`IMAGE_STALE`, exit `4`). A
  freed block is neither zeroed nor reused before the metadata freeing it is durable on disk; if an
  overwrite cannot fit its new blocks beside the old ones, the write is refused as full disk and
  changes nothing (no reuse in place). After any error out of `Ext4Volume::sync` or
  `write_dirty_blocks` — including `path_matches_session`, `seek`, or `read_exact` before the first
  byte hits disk — or a `sync_all` error in `fos sync`, that session ends permanently: every
  subsequent read, write, check (`fsck_validate`/`fsck_findings`), `reopen_if_same_file`, and
  `fos sync` (which flushes through the session's own locked file) refuses with `IMAGE_UNCLEAN`
  (exit `14`) stating an earlier write broke off, never healing on a later write, and drop leaves
  `EXT4_VALID_FS` on disk as it was before the failed call (unchanged if nothing had been written,
  cleared if dirty). If an opened image has `EXT4_VALID_FS`
  cleared, `EXT4_ERROR_FS` (`0x0002`) set, or `EXT4_ORPHAN_FS` (`0x0004`) set, both writable opens
  and read-only opens (`Ext4Volume::open_file_read_only`, under a shared lock) run full structural
  consistency validation, opening normally if consistent (where every file has exact old or exact
  new bytes, without clearing `0x0002` or `0x0004` on close, and changing zero bytes for read-only
  opens) or refusing with `IMAGE_UNCLEAN` (exit `14`, reporting the finding count and first
  finding) without writing anything if inconsistent. Directory entries of kind `0` (`UNKNOWN`) and
  `3..=7` (char/block devices, FIFO, socket, symlink) and hard-linked files whose reference count
  matches `links_count` are accepted as valid ext4 (opening, listing, and passing `fsck`, with
  unreadable kinds refused per entry rather than for the whole directory); kind `>= 8`, mismatched
  `file_type` vs inode mode, or mismatched `links_count` are refused as damage. `fsck_validate()`
  and `fsck_findings()` also validate zero 64-bit size, no extents, and zero blocks on devices,
  FIFOs, and sockets, non-zero 32-bit size and present target bytes (inline under 60 bytes or
  contiguous extent blocks without holes, including data block `first_data` for non-root files and
  symlinks) on symlinks, zero `i_dtime` on in-use inodes, set bitmap tail padding
  bits, contiguous zero-based directory extents and in-EOF file extents, `.` and `..` at entries 0
  and 1 of directory block 0, valid superblock cluster/reserved/orphan fields
  (`s_r_blocks_count_lo`, `s_log_cluster_size`, `s_clusters_per_group`, `s_last_orphan`), valid
  `i_extra_isize`, and unset `EXT4_ERROR_FS`/`EXT4_ORPHAN_FS`. Inodes with external extended
  attribute blocks (`i_file_acl_lo != 0`, which add a block to `i_blocks_lo`) and non-extent
  (block-mapped) slow symlinks are refused because this ext4 implementation does not model external
  EA blocks or legacy block maps. Host-zone redirections re-verify zone confinement on commit and
  open the target with `O_NOFOLLOW | O_NONBLOCK` on regular files, and host-zone `mv` refuses
  moving escaping or dangling symlinks. Creating a zone without `--overwrite` never moves or
  deletes an existing zone directory or dangling symlink that appears between pre-check and swap
  (refusing with `ZONE_DIR_EXISTS`, exit `4`). Overwriting a zone on ext4 checks
  the existing zone tree and any leftover `.new.NAME`/`.old.NAME` trees for unremovable entries
  before the first write so every byte stays untouched on refusal; on `ffsd`, zone table updates
  (`create`, `exec`, `destroy`) coordinate under an `ffsd` path lease on `/var/lib/fos/zones.state`
  and merge against a fresh read before persisting. `fos zone create` persists `/var/lib/fos/zones.state`
  on the same handle right after the new tree replaces `/zones/NAME` and before removing `.old.NAME`,
  rolling back `/zones/NAME` only when saving `zones.state` fails with a definite refusal while the
  image is healthy (never rolling back on an uncertain `ffsd` outcome such as `OUTCOME_UNKNOWN`) so the zone
  table and files never contradict each other. Each failure step reports what is on disk at that
  moment (or says disk state is unknown when a rename or `zones.state` write breaks off mid-sync),
  never claiming no zone was created when a swap may have landed or claiming the old zone moved to
  `.old.NAME` when `rename` never ran; if removing `.old.NAME` fails after the new zone and its
  record are saved (on ext4 or on a host fixture folder), the in-memory zone table is updated to
  match disk and the error states that the new zone is in place and what remains lies in `.old.NAME`. Read-only image opens are refused
  with `IMAGE_BUSY` while a writer holds the image and refuse all mutating volume calls with
  `EACCES`. `Ext4Volume::open_bytes` refuses `s_rev_level != 1`, `s_first_ino != 11`, and inline
  extent headers with `eh_max == 0` or `eh_max > 4`.
  An answer of `ffsd` says that a path names nothing only by its
  code `NOT_FOUND`, `IO_TIMEOUT` exits `8` (`deadline`), and `ACTIVATION_CANCELLED` exits `94`
  (`terminate`, while a lost mutating reply whose retry returns `ACTIVATION_CANCELLED` keeps `11`
  `OUTCOME_UNKNOWN`). File commands and redirections use these three codes too, with `4` for
  `LEASE_CONFLICT` and the codes of a busy (`4`) or unclean (`14`) image. After any other refusal of
  `ffsd` they exit `1`, as in any shell (`grep` exits `2`). A single write to a `--root-image` that
  breaks off before the metadata has changed nothing. From then on it is `OUTCOME_UNKNOWN` (`11`).
  `fos zone create` exits `11` if a step that changes `/zones/NAME` or the zone table ended with
  `OUTCOME_UNKNOWN` and a look at the volume does not settle it. After another failure it exits with
  the code of that refusal or with `16`. `fos zone exec` keeps the code of
  the command that ran, or `16` instead of `0`, and says that its count in the zone table was not
  written or that this is not known. If a
  redirected output cannot be written, that failure gives the exit code, but an `11` of the command
  itself stays, and what was meant for standard error goes to that of the shell. `FfsdClient` mixes a per-session random nonce into every
  `op_id`, refuses
  `lease_acquire` replies with `live: false` (`LEASE_CONFLICT`, exit `4`), and recreated `ffsd`
  zones advance a persisted `incarnation` counter in `zones.state` so their scoped client activation
  does not reuse a cancelled zone's id. Importing a host directory into ext4 refuses a symlinked
  root directory and opens files with `O_NOFOLLOW | O_NONBLOCK` plus regular-file verification.
  Unknown `fos` `--opt=VALUE` options omit `=VALUE` from usage errors (and secret/crash commands
  omit unknown option tokens completely); fixed-arity `fos watch register/poll` and `fos fs-lease acquire`
  preserve arguments behind `--` as positionals rather than options. Interactive completion replaces
  the full quote-aware trailing shell word so completions cannot break out of quotes, history
  redaction protects `--`-prefixed values, values behind `--`, escaped-quote subshells, and
  backslash-escaped scripts, and `$(...)` scanning respects `${...}` parameter expansions and
  comments after any shell delimiter. An image whose superblock names a feature that the shell's formatter does not set,
  such as a journal or metadata checksums, is refused;
  `fos-sh --run01-self-test` requires `--nerve-dir <dir>` (exit `2` if omitted) with no inline
  mock `.nerve` schema.
- `fos situation` without a connected plane stays exit `0` with `unknown` sections and a next
  command. When a connected plane refuses or fails any query, `fos situation` names the plane error
  code (never `"unreachable"`), still queries the remaining methods, never invents `0`/`false` or
  marks a refused source `known`, preserves all answered sections and sibling fields in both JSON
  and text output, and exits `10` (`PARTIAL_SITUATION`, class `partial`, `ok: false`).
- With `--json`, every refusal (plane, terminal, `ffsd`, mounted state reload, missing file, or
  usage) emits one JSON error envelope on `stdout` (runtime refusals keep `stderr` empty).
- `fos config trial-start` accepts `--window-ms <ms>` and `fos config trial-eval` accepts
  `--confirm` or `--withhold` (mutually exclusive); the plane's own clock decides trial deadlines.
- Agent mail (`fos-lvb12.1`): `fos mail send`, `fos mail inbox`, `fos mail events`,
  `fos mail reply`, `fos mail ack`, and `fos mail mark-read` are registered in `FOS_COMMANDS`
  (all refuse `--dry-run` and `--require-approval` with exit `2`). `send` and `reply` take body
  text from `--body <text>` or standard input (refusing with exit `2` when standard input is a
  terminal and `--body` is omitted). Any request whose encoded JSON frame exceeds the plane's
  `65,536`-byte frame cap is refused with exit `2` before connecting or sending, naming the exact
  encoded size and byte excess. Mail subjects, bodies, and senders are foreign untrusted text:
  text output declares them untrusted, escapes all control/bidi characters, and prefixes every
  body line with `  | ` so no body line can imitate shell output. Text mode for `inbox` and
  `events` forwards plane warnings to `stderr` through `visible()`. An `Unknown` subject or body
  from the plane is reported as `subject=unknown` / `body=unknown` with its reason, keeps the other
  letters of the page, and exits `10` (`MAIL_SUBJECT_UNKNOWN` / `MAIL_BODY_UNKNOWN`), never as an
  empty subject or empty letter. Truncated `inbox`/`events` pages require `count == rows.len()`, at least one
  row, and `next_cursor` strictly greater than the requested cursor (supporting full `u64` cursors
  above `i64::MAX`), printing the exact continuation command (`next: fos mail inbox --after <n>` /
  `fos mail events --after <n>`) and adding it to `commands` under `--json`; if `--actor` contains
  characters `visible()` would change, no runnable `--actor` command is printed (`next: repeat the
  same call with --after <n>`). Mutating mail commands accept `--idem <key>` (or generate a unique
  key); on a lost reply they exit `11` (`OUTCOME_UNKNOWN`) with text and `--json` carrying the
  same message and never printing a mutated argument: if the body came from `--body` and
  `visible()` leaves it unchanged, the retry command includes `--body`; if the body came from
  standard input or `visible()` would change it, the retry command omits `--body` and instructs
  feeding the same body on standard input; if `visible()` would change the recipient, subject,
  message id, actor, or key, no command is printed and the message tells the caller to repeat the
  same call with `--idem <key>`. Plane refusals map `MESSAGE_NOT_FOUND` -> exit `3`,
  `IDEMPOTENCY_CONFLICT` -> exit `4`, and foreign-session refusals (`SESSION_MISMATCH` /
  `PERMISSION_DENIED`) -> exit `5`. Missing or wrong-typed reply fields, zero `delivered_count`,
  or mismatched sender/recipient/idempotency key/`reply_to`/`message_id` receipts on any of the
  six methods fail closed with `MALFORMED_REPLY` (exit `14`).
- Lost-reply recovery for `approval.vote`: an omitted `approved` field counts as an approval
  (matching `hosted-plane`); for an approval the advice names `fos approval status <id> --json`
  and tells the caller to check `admitted_count`, `consumed`, and expiry (`admitted_count` drops
  to `0` after expiry even when a vote or consumption was recorded); for a denial no query shows
  whether it was recorded, and the advice directs the caller to read `fos approval status <id>
  --json` first because the id may have been re-issued and a new vote would then count for the
  new request.

## Nerve interface

`fos-sh` reads `.nerve` interface files (such as `nerve/lease.nerve`) to synthesize CLI
subcommand/flag completions, reversibility annotations (`R0`–`R3`), and `--dry-run` discovery.
Interactive history entries pass through secret redaction prior to Atlas persistence.

## Lab scenarios

For the guest console, exercise bounded parsing, admission rollback, stale
responses and a failed reap before attaching the real child backend. Drive
the same terminal protocol on x86_64 and aarch64. Require boot, process
identity, distinct generations, replies, live reservations, exact release,
Witness records, Atlas replay and clean program exit in one run. Retain
each attempt's serial stream and console transcript. Missing artifacts or
an unexecuted architecture carry no Native credit.
Check the create-only and crash-before-sync cases in a bounded model first.
For a clean restart, require a fresh input on the first boot, refusal to
replace it and exact recovery on the second. Check retained Witness effects
and fresh service generation independently of the file contents.

- `fos-b9yp`: nested `$(...)` with quoted delimiters compared byte-for-byte against `dash` on a
  pinned script corpus (`scripts/test_run01_e2e.py`).
- `fos-owp7`: mid-pipeline memory/budget admission failure verifying zero leaked stages, pipes,
  or reservations.
- `fos-jqm8`: `.nerve` completion plus completing a filename containing whitespace and
  `$(echo PWNED)`, verifying single-argument preservation and zero substitution execution.
- `fos-46tm`: interrupting a pipeline with a blocked reader, verifying exit `130` matching
  `dash` and `JobRegion` quiescence (`FOS-INV-04`).

## Open questions

- Full Oils/yash conformance suite runs and FrankenTUI inline line-editor rendering on native
  console stay open pending `GFT.04` terminal job-control and `RTM.01` process bring-up (default:
  verify the core POSIX parser, differential `dash` corpus, job-region quiescence, and `.nerve`
  completion now under `Hosted` and `Simulated` lanes).
