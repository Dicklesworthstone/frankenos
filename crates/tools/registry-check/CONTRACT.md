# registry-check

The [GOV.02 checker](../../../docs/spec/registries.md) is a safe, std-only
development library and CLI binary (`registry-check`). The library performs no
I/O: the caller supplies reviewed requirements, raw registry texts, observed
targets/sites/edges and the memory and CPU for a finite check. It has no
service principal, capabilities, external effects, callbacks, persistent state
or unsafe sites. It returns the first discrepancy in a deterministic order
without echoing untrusted data. Discard interrupted attempts and restart with
the same snapshot. The scaffold policy forbids unsafe code on every target.

The caller must obtain checker identities, target inventory, due subjects
and permitted edges independently of the observations. This layer checks
those relationships across `registries/invariants.toml`,
`registries/unsafe-crates.toml`, `registries/unsafe_ledger.toml`,
`registries/proof_manifest.toml` and `registries/linux_abi.toml`. It cannot
establish source provenance beyond clean-room rules, run MIR macro-expansion
checks (`GOV.09`), exercise a checker or grant proof credit (`LAB.10`).

The `registry-check` binary reads the five active registries under `--root`,
the paired Linux traces in `registries/linux_abi_observations.json`,
a nonempty `--edges-tsv`, and at least one of `--unsafe-sites-tsv` or
`--scan-targets-tsv`. The latter supplies explicit Cargo target tuples from
`cargo metadata`. The source scan is lexical and cannot qualify expanded code.
It takes a site's id from the `// SAFETY: SITE-…:` comment right before it.
`--list-unsafe-sites` prints every site with its line, id, item and fault and
needs no edges.
The CLI exits `0` on pass, `1` on a failed rule and
`2` on missing or unreadable inputs.
The number check binds every observed event to its architecture, source
and named row, including repeated calls. An observation supplies no proof
that Graft has a handler.

The optional REL.02 check requires both `--expected-commit` and
`--gate-lanes-tsv` with tab-separated lane, verdict, embedding and commit.
The caller supplies independently verified observations. The CLI reports
`claims=unrequested` when both inputs are absent.

The development test runs `python3 -IB scripts/cargo_inventory.py --scaffold-edges`
on the exported workspace. The runner pays for a bounded, locked offline
Cargo metadata query. The test supplies the resulting direct dependency rows
to the library alongside the target, invariant and subject fixtures. Missing
tools, unresolved sources, malformed rows and an empty observation fail the
test. The permitted edges remain independent of Cargo's observations.

The separate [GFT.01 test target](../../../docs/spec/graft.md) reads four
one-byte samples and checks four absent siblings under its own Linux
`/proc/self`. Its host test runner pays for these bounded reads. No values
are retained. The library itself still performs no I/O.

## Contract metadata

- **Package:** `registry-check`
- **Purpose:** Zero-dependency GOV.02 registry, unsafe-crate allowlist, per-site unsafe ledger, layer dependency-edge, clean-room Linux ABI, dependency admission, and claims/proof-manifest static validator (`GOV.02`, `GOV.06`, `REL.02`).
- **Layer:** tools
- **Principal:** Caller-owned static validator library and CLI (`registry-check`, invoked by build gates and `scripts/test_gov02_e2e.py`; no daemon principal).
- **Provided Interfaces:** `registry_check::registries` and `registry_check::placement` validation library and `registry-check` CLI (`--root`, `--edges-tsv`, `--unsafe-sites-tsv`, `--scan-targets-tsv`, `--gate-lanes-tsv`, `--check-deps`, `--genmc-record`, `--placement-targets-tsv`, `--placement-manifest`, `--placement-json`, `--placement-inventory-only`) (`src/lib.rs`, `src/placement.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (root workspace `std`-only crate, zero external crates).
- **Grants:** Caller-directed read-only access to `--root` registries, Linux ABI observation JSON, TSV input snapshots, and Cargo target source files (reason: verify workspace governance registries and lexical unsafe sites without mutating repo files).
- **Effects:** R0 (read-only static validation and deterministic exit code `0`/`1`/`2` emission).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** `MAX_JSON_BYTES` cap on JSON reads, strict symlink refusal in source scans, deterministic first-discrepancy diagnostic without echoing untrusted payloads.
- **Invariants:** `FOS-INV-01` (`src/registries.rs`, `src/main.rs` — enforces exact `(package, target_kind, target_name)` unsafe allowlist, per-site ledger coverage, and `#![forbid(unsafe_code)]`), `FOS-INV-20` (`src/registries.rs` — deterministic registry checks), `FOS-INV-21` (`src/registries.rs` — strict status/claims honesty without embedding promotion).
- **Refusal:** Fails closed with exit `1` on duplicate TOML keys, unledgered unsafe sites, disallowed dependency edges, missing/stale invariants, clean-room ABI violations, or unreviewed transitive crates, and exit `2` on missing/unreadable inputs.
- **Cancellation:** Stateless per invocation; interrupted checks emit no passing status and require re-running on the same snapshot.
- **Recovery:** Purely stateless; zero persistent files written.
- **Evidence Class:** Static, Hosted
- **Determinism:** Fully deterministic validation order and diagnostic output for identical snapshot inputs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Lexical source scan cannot verify macro-expanded MIR (`GOV.09` `fos-mir-gate` owns expanded checks) and never grants proof or hardware execution credit.
