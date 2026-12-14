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
