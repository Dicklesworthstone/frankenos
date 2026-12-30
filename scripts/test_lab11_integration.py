#!/usr/bin/env python3
"""LAB.11 G0 integration (fos-46o): fos-reference against Nucleus over a million seeded operations.

Subjects, from fos-46o: LAB.04 (the oracle integration, scripts/test_lab04_integration.py),
NUC.01 (objects, handles, rights) and NUC.02 (regions, obligations, budgets). Each contributes a
product cell: its own G0 harness, run here in a fresh process on the Simulated embedding. The
LAB.11 readiness receipt (scripts/test_lab11_e2e.py, fos-t6oo6) runs the hand-worked trace on the
model alone; it is required, and it can never stand for a Nucleus result.

The Nucleus comparison has four more cells:
  - hand-worked: `fos-refine hand-worked` replays the 12-unit trace on both sides at 4 KiB and
    16 KiB pages and must catch the independently seeded rights resurrection (Rights), double
    refund (Settlement) and premature close (Quiescence);
  - objects-v1/4096 and objects-v1/16384: the seeded differential, 16384 seeds x 64 steps
    (1,048,576 operations) per page size, with zero divergences and zero oracle faults;
  - divergences: scripts/check_divergences.py over registries/divergences.toml, the executed
    fos-reference `divergences` tests and both campaign reports. Every registered row must name
    a test that ran and passed, and the campaign must show no unregistered difference.

The matcher accepts exactly one current cell per identity and names every missing, duplicate,
foreign, wrong-producer, stale, empty, failed or substituted cell. The run checks itself: the
readiness receipt offered as NUC.02's product or as the hand-worked Nucleus result must be
rejected; the hand-worked trace and a short objects-v1 run are replayed in fresh processes and
must match byte for byte; and a perturbed copy of the 4 KiB campaign report (one divergence)
must be named as the first mismatch, with the observation that differs.

Prerequisites: the fos-nucleus-object, fos-nucleus-region, fos-frame-sync, fos-refine and
fos-oracle-readiness CLIs, the fos-oracle-readiness lab04_lab11 test harness and the
fos-reference `divergences` test harness (named `divergences-<hash>` by cargo), all built from
this tree; a binary older than its sources is stale. Invocation:
`python3 -IB scripts/test_lab11_integration.py [--unit] [--seeds N] --oracle-tests-bin PATH
--divergences-tests-bin PATH [--object-bin PATH] [--region-bin PATH] [--frame-sync-bin PATH]
[--refine-bin PATH] [--oracle-bin PATH]`. Each run writes events.jsonl and the campaign reports
under BIG_SCRATCH, never the checkout, and keeps them for replay. Nothing else needs tearing down.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every cell matched, both substitutions rejected, replays matched, perturbation named)
  1 = failed (a mismatch, a failed subject, an accepted substitution or a replay difference)
  2 = did-not-run (a missing binary or a subject that could not run)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import time
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lab10_integration as base  # noqa: E402

ROOT = base.ROOT
DEBUG = base.DEBUG
PRODUCTS = {
    "LAB.04": "scripts/test_lab04_integration.py",
    "NUC.01": "scripts/test_nuc01_e2e.py",
    "NUC.02": "scripts/test_nuc02_e2e.py",
}
READINESS = "scripts/test_lab11_e2e.py"
HAND_WORKED = "fos-refine hand-worked"
OBJECTS_V1 = "fos-refine objects-v1"
DIVERGENCES = "scripts/check_divergences.py"
PAGE_SIZES = (4096, 16384)
STEPS_PER_SEED = 64
FULL_G0_SEEDS = 16384
TARGET_IDENTITY = "fos-nucleus-object+fos-nucleus-region"
# rights resurrection, double refund, premature close (fos-46o design)
SEEDED = ("Rights", "Settlement", "Quiescence")
EXPECTED: dict[tuple[str, str], str] = {
    **{("product", s): p for s, p in PRODUCTS.items()},
    ("readiness", "LAB.11"): READINESS,
    ("nucleus", "hand-worked"): HAND_WORKED,
    **{("nucleus", f"objects-v1/{size}"): OBJECTS_V1 for size in PAGE_SIZES},
    ("nucleus", "divergences"): DIVERGENCES,
}
DIVERGENCE_TESTS = "crates/lab/fos-reference/tests/divergences.rs"
REGISTRY = "registries/divergences.toml"


def source_closure_digest(crates: list[Path], extra_files: list[Path] | None = None) -> str:
    """Deterministic SHA-256 over the full transitive path-dep closure + extra files (no mtime/git)."""
    all_crates = sorted({dep for c in crates for dep in base.path_dependencies(c)})
    paths: set[Path] = set()
    for crate in all_crates:
        for candidate in (crate / "Cargo.toml", crate / "Cargo.lock"):
            if candidate.is_file() and not candidate.is_symlink():
                paths.add(candidate.resolve())
        src = crate / "src"
        if src.is_dir():
            for rs in src.rglob("*.rs"):
                if rs.is_file() and not rs.is_symlink():
                    paths.add(rs.resolve())
    missing_extras: list[str] = []
    for extra in extra_files or ():
        if extra.is_file() and not extra.is_symlink():
            paths.add(extra.resolve())
        else:
            missing_extras.append(extra.name)
    h = hashlib.sha256()
    root_res = ROOT.resolve()
    for p in sorted(paths):
        try:
            label = p.relative_to(root_res).as_posix()
        except ValueError:
            label = p.name
        h.update(label.encode("utf-8") + b"\0")
        h.update(base.sha256_bytes(p.read_bytes()).encode("ascii") + b"\n")
    for name in sorted(missing_extras):
        h.update(f"MISSING_OR_SYMLINK:{name}\n".encode("utf-8"))
    return h.hexdigest()


def compute_coverage_sha256(
    page_size: int,
    expected_seeds: int,
    records: list[dict],
    target: str = TARGET_IDENTITY,
) -> str:
    """Order-independent canonical SHA-256 matching `fos-refine::aggregate_seed_records`."""
    sorted_recs = sorted(records, key=lambda r: r["seed"])
    h = hashlib.sha256()
    h.update(b"fos-lab11-coverage-v1\0")
    h.update(struct.pack("<IQ", page_size, expected_seeds))
    h.update(target.encode("utf-8") + b"\0")
    for rec in sorted_recs:
        h.update(struct.pack("<QI", rec["seed"], rec["steps"]))
        h.update(bytes.fromhex(rec["chain_sha256"]))
        h.update(struct.pack("<BB", int(rec["committed"]), int(rec["home_first_revoked"])))
    return h.hexdigest()


def verify_seed_records(
    records: list[dict],
    *,
    page_size: int,
    expected_seeds: int,
    expected_coverage_sha256: str | None = None,
    reference_records: list[dict] | None = None,
    claimed_counts: dict | None = None,
) -> dict[str, object]:
    """Independently verify per-seed coverage proof, detecting duplicates, omissions, truncation,
    all-zero receipts, swapped histories, per-seed outcome reassignments, moved divergent steps,
    and false caller counts. Accepts legitimate reorderings of independent seed reports.

    Compares EVERY result field (`steps`, `chain_sha256`, `committed`, `home_first_revoked`)
    by `(page_size, seed)` in canonical seed order BEFORE reducing to summary totals (`fos-yoqv9`/`fos-ldap6`)."""
    errors: list[dict[str, object]] = []
    if type(page_size) is not int or page_size not in PAGE_SIZES:
        err = dict(code="WrongGranule", observed=page_size)
        return dict(
            status="failed",
            evidence_scope="per_seed_verified_records" if reference_records is not None else "per_seed_coverage_digest_only",
            first_mismatch=err,
            errors=[err],
        )
    if type(expected_seeds) is not int or expected_seeds < 1:
        err = dict(code="InvalidSeedCount", observed=expected_seeds)
        return dict(
            status="failed",
            evidence_scope="per_seed_verified_records" if reference_records is not None else "per_seed_coverage_digest_only",
            first_mismatch=err,
            errors=[err],
        )
    if not isinstance(records, list) or len(records) != expected_seeds:
        err = dict(code="SeedCountMismatch", expected=expected_seeds, observed=len(records) if isinstance(records, list) else None)
        return dict(
            status="failed",
            evidence_scope="per_seed_verified_records" if reference_records is not None else "per_seed_coverage_digest_only",
            first_mismatch=err,
            errors=[err],
        )

    seen_seeds: Counter[int] = Counter()
    parsed: list[dict] = []
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(dict(code="MalformedSeedRecord", index=idx))
            continue
        rec_ps = rec.get("page_size", page_size)
        if type(rec_ps) is not int or rec_ps != page_size:
            errors.append(dict(code="WrongGranule", index=idx, expected=page_size, observed=rec_ps))
            continue
        seed = rec.get("seed")
        steps = rec.get("steps")
        chain = rec.get("chain_sha256")
        committed = rec.get("committed")
        revoked = rec.get("home_first_revoked")
        if type(seed) is not int or seed < 0 or seed >= expected_seeds:
            errors.append(dict(code="ForeignSeed", index=idx, seed=seed))
            continue
        seen_seeds[seed] += 1
        if type(steps) is not int or steps != STEPS_PER_SEED:
            errors.append(dict(code="TruncatedTerminalStep", page_size=page_size, seed=seed, expected=STEPS_PER_SEED, observed=steps))
            continue
        if not isinstance(chain, str) or not re.fullmatch(r"[0-9a-f]{64}", chain) or chain == "0" * 64:
            errors.append(dict(code="AllZeroOrInvalidSeedDigest", page_size=page_size, seed=seed, observed=chain))
            continue
        if not isinstance(committed, bool) or not isinstance(revoked, bool):
            errors.append(dict(code="MalformedOutcomeFlag", page_size=page_size, seed=seed))
            continue
        parsed.append(rec)

    dups = sorted(s for s, n in seen_seeds.items() if n > 1)
    missing = sorted(set(range(expected_seeds)) - set(seen_seeds))
    if dups or missing:
        errors.append(dict(code="DuplicateOrOmittedSeed", page_size=page_size, duplicated=dups, omitted=missing))

    if errors:
        return dict(
            status="failed",
            evidence_scope="per_seed_verified_records" if reference_records is not None else "per_seed_coverage_digest_only",
            first_mismatch=errors[0],
            errors=errors,
        )

    sorted_recs = sorted(parsed, key=lambda r: r["seed"])

    # Compare EVERY result field by `(page_size, seed)` in canonical seed order BEFORE reducing!
    if reference_records is not None:
        if not isinstance(reference_records, list) or len(reference_records) != expected_seeds:
            errors.append(dict(code="MalformedReferenceRecords", page_size=page_size))
        else:
            ref_by_key: dict[tuple[int, int], dict] = {}
            ref_bad = False
            for r in reference_records:
                if not isinstance(r, dict):
                    ref_bad = True
                    break
                r_ps = r.get("page_size", page_size)
                r_seed = r.get("seed")
                if type(r_ps) is not int or r_ps != page_size or type(r_seed) is not int or r_seed < 0 or r_seed >= expected_seeds:
                    ref_bad = True
                    break
                key = (r_ps, r_seed)
                if key in ref_by_key:
                    ref_bad = True
                    break
                ref_by_key[key] = r
            if ref_bad:
                errors.append(dict(code="MalformedReferenceRecords", page_size=page_size))
            else:
                for rec in sorted_recs:
                    seed = rec["seed"]
                    ref = ref_by_key.get((page_size, seed))
                    if ref is None:
                        errors.append(dict(code="MissingReferenceSeed", page_size=page_size, seed=seed))
                        continue
                    if (
                        type(ref.get("steps")) is not int
                        or not isinstance(ref.get("chain_sha256"), str)
                        or not isinstance(ref.get("committed"), bool)
                        or not isinstance(ref.get("home_first_revoked"), bool)
                    ):
                        errors.append(dict(code="MalformedReferenceSeed", page_size=page_size, seed=seed))
                        continue
                    if rec["steps"] != ref["steps"]:
                        errors.append(
                            dict(
                                code="SeedFieldMismatch",
                                page_size=page_size,
                                seed=seed,
                                field="steps",
                                expected=ref["steps"],
                                observed=rec["steps"],
                            )
                        )
                    if rec["chain_sha256"] != ref["chain_sha256"]:
                        errors.append(
                            dict(
                                code="SeedHistoryMismatch",
                                page_size=page_size,
                                seed=seed,
                                field="chain_sha256",
                                expected_chain=ref["chain_sha256"],
                                observed_chain=rec["chain_sha256"],
                            )
                        )
                    if rec["committed"] != ref["committed"]:
                        errors.append(
                            dict(
                                code="SeedOutcomeMismatch",
                                page_size=page_size,
                                seed=seed,
                                field="committed",
                                expected=ref["committed"],
                                observed=rec["committed"],
                            )
                        )
                    if rec["home_first_revoked"] != ref["home_first_revoked"]:
                        errors.append(
                            dict(
                                code="SeedOutcomeMismatch",
                                page_size=page_size,
                                seed=seed,
                                field="home_first_revoked",
                                expected=ref["home_first_revoked"],
                                observed=rec["home_first_revoked"],
                            )
                        )

    obs_commits = sum(1 for r in sorted_recs if r["committed"])
    obs_aborts = len(sorted_recs) - obs_commits
    obs_revoked = sum(1 for r in sorted_recs if r["home_first_revoked"])
    obs_stale = len(sorted_recs) - obs_revoked
    obs_steps = sum(r["steps"] for r in sorted_recs)

    if claimed_counts is not None:
        if not isinstance(claimed_counts, dict):
            errors.append(dict(code="FalseCallerCount", page_size=page_size, field="*", expected="dict", observed=type(claimed_counts).__name__))
        else:
            want = dict(
                seeds=expected_seeds,
                total_steps=obs_steps,
                commits=obs_commits,
                aborts=obs_aborts,
                home_first_revoked=obs_revoked,
                receiver_first_stale=obs_stale,
            )
            for k, v in want.items():
                if k in claimed_counts and (type(claimed_counts[k]) is not int or claimed_counts[k] != v):
                    errors.append(dict(code="FalseCallerCount", page_size=page_size, field=k, expected=v, observed=claimed_counts[k]))

    computed_cov = compute_coverage_sha256(page_size, expected_seeds, sorted_recs)
    if expected_coverage_sha256 is not None and computed_cov != expected_coverage_sha256:
        errors.append(
            dict(
                code="CoverageDigestMismatch",
                page_size=page_size,
                expected=expected_coverage_sha256,
                observed=computed_cov,
            )
        )

    return dict(
        status="passed" if not errors else "failed",
        evidence_scope="per_seed_verified_records" if reference_records is not None else "per_seed_coverage_digest_only",
        page_size=page_size,
        seeds=expected_seeds,
        total_steps=obs_steps,
        commits=obs_commits,
        aborts=obs_aborts,
        home_first_revoked=obs_revoked,
        receiver_first_stale=obs_stale,
        coverage_sha256=computed_cov,
        first_mismatch=errors[0] if errors else None,
        errors=errors,
    )


def verify_bounded_seed_records_e2e(refine_bin: Path, seeds: int = 4) -> dict[str, object]:
    """Bounded diagnostic control: invoke `fos-refine seed-records` twice independently at both
    page sizes and compare every reported per-seed outcome against independently replayed records.
    Explicitly non-promoting (`promotion_eligible=False`) and never substitutes for 16,384-seed G0."""
    if type(seeds) is not int or seeds < 1:
        return dict(
            status="did-not-run",
            promotion_eligible=False,
            evidence_scope="bounded_seed_records_control_not_full_campaign",
            reason=f"invalid seeds {seeds!r}",
        )
    if not refine_bin.is_file():
        return dict(
            status="did-not-run",
            promotion_eligible=False,
            evidence_scope="bounded_seed_records_control_not_full_campaign",
            reason=f"missing binary {refine_bin.name}",
        )
    per_size: dict[int, dict[str, object]] = {}
    all_ok = True
    any_unrun = False
    for ps in PAGE_SIZES:
        try:
            p1 = subprocess.run(
                [str(refine_bin), "seed-records", str(seeds), str(ps)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            p2 = subprocess.run(
                [str(refine_bin), "seed-records", str(seeds), str(ps)],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except subprocess.TimeoutExpired:
            all_ok = False
            per_size[ps] = dict(status="failed", reason="timeout")
            continue
        except OSError as exc:
            any_unrun = True
            per_size[ps] = dict(status="did-not-run", reason=f"unavailable: {type(exc).__name__}")
            continue
        if p1.returncode != 0 or p2.returncode != 0:
            all_ok = False
            per_size[ps] = dict(status="failed", rc1=p1.returncode, rc2=p2.returncode)
            continue
        try:
            d1 = base._strict_json_loads(p1.stdout)
            d2 = base._strict_json_loads(p2.stdout)
        except (ValueError, RecursionError):
            all_ok = False
            per_size[ps] = dict(status="failed", reason="invalid JSON")
            continue
        if (
            not isinstance(d1, dict)
            or not isinstance(d2, dict)
            or d1.get("check") != "objects-v1-seed-records"
            or d2.get("check") != "objects-v1-seed-records"
            or d1.get("status") != "passed"
            or d2.get("status") != "passed"
            or type(d1.get("page_size")) is not int
            or d1.get("page_size") != ps
            or type(d2.get("page_size")) is not int
            or d2.get("page_size") != ps
            or any(
                (
                    ("target" in d and d["target"] != TARGET_IDENTITY)
                    or ("permitted_divergences" in d and d["permitted_divergences"] != [])
                    or ("seed_start" in d and (type(d["seed_start"]) is not int or d["seed_start"] != 0))
                    or ("steps_per_seed" in d and (type(d["steps_per_seed"]) is not int or d["steps_per_seed"] != STEPS_PER_SEED))
                    or ("divergences" in d and (type(d["divergences"]) is not int or d["divergences"] != 0))
                    or ("oracle_faults" in d and (type(d["oracle_faults"]) is not int or d["oracle_faults"] != 0))
                )
                for d in (d1, d2)
            )
        ):
            all_ok = False
            per_size[ps] = dict(status="failed", reason="malformed seed-records envelope")
            continue
        cov1 = d1.get("coverage_sha256")
        cov2 = d2.get("coverage_sha256")
        if (
            not isinstance(cov1, str)
            or not re.fullmatch(r"[0-9a-f]{64}", cov1)
            or cov1 == "0" * 64
            or cov1 != cov2
        ):
            all_ok = False
            per_size[ps] = dict(status="failed", reason="invalid or mismatched coverage_sha256")
            continue
        ver = verify_seed_records(
            d1.get("seed_records"),
            page_size=ps,
            expected_seeds=seeds,
            expected_coverage_sha256=cov2,
            reference_records=d2.get("seed_records"),
            claimed_counts=d1,
        )
        per_size[ps] = ver
        if ver["status"] != "passed":
            all_ok = False
    status = "failed" if not all_ok else ("did-not-run" if any_unrun else "passed")
    return dict(
        status=status,
        promotion_eligible=False,
        evidence_scope="bounded_seed_records_control_not_full_campaign",
        seeds=seeds,
        per_size=per_size,
    )


def granule_verdicts(
    cells: list[dict],
    trees: set[str],
    runs: set[str],
    required_seeds: int = FULL_G0_SEEDS,
) -> dict[int, str]:
    """Evaluate 4 KiB and 16 KiB cells independently so a short 16 KiB run preserves 4 KiB."""
    mismatches = match_inventory(cells, trees, runs, required_seeds)
    bad_by_name: dict[str, list[dict]] = {}
    for m in mismatches:
        if m.get("scope") == "nucleus" and isinstance(m.get("name"), str):
            bad_by_name.setdefault(m["name"], []).append(m)
    present = {c.get("name") for c in cells if isinstance(c, dict) and c.get("scope") == "nucleus"}
    out: dict[int, str] = {}
    for size in PAGE_SIZES:
        cname = f"objects-v1/{size}"
        if cname not in present:
            out[size] = "did-not-run"
        elif cname in bad_by_name:
            out[size] = "failed"
        else:
            out[size] = "passed"
    return out


def cell_problem(identity: tuple[str, str], cell: dict, seeds: int) -> str | None:
    """Why a current, correctly produced cell still does not pass; None when it does."""
    scope, name = identity
    if cell.get("status") != "passed":
        return f"status={cell.get('status')}"
    observed = cell.get("observed")
    if observed is not None and not isinstance(observed, dict):
        return f"malformed observed={observed!r}"
    observed = observed or {}
    if scope == "product":
        passed, total = cell.get("cases_passed"), cell.get("cases_total")
        gaps = cell.get("gaps")
        if (type(passed) is not int or type(total) is not int or passed < 1
                or passed != total or gaps not in (None, [])):
            return f"{passed}/{total} gaps={gaps}"
    elif name == "hand-worked":
        raw_ps = observed.get("page_sizes")
        ps_ok = (
            isinstance(raw_ps, list)
            and len(raw_ps) == len(PAGE_SIZES)
            and all(type(x) is int and x == y for x, y in zip(raw_ps, PAGE_SIZES))
        )
        raw_caught = observed.get("seeded_faults_caught")
        caught = (
            set(raw_caught)
            if isinstance(raw_caught, list) and all(isinstance(x, str) for x in raw_caught)
            else set()
        )
        if not ps_ok or not set(SEEDED) <= caught:
            return f"page_sizes={raw_ps} missing={sorted(set(SEEDED) - caught)}"
    elif name.startswith("objects-v1/"):
        if type(seeds) is not int or seeds < 1:
            return f"invalid required seeds={seeds!r}"
        want = dict(page_size=int(name.split("/")[1]), seeds=seeds, total_steps=seeds * STEPS_PER_SEED,
                    divergences=0, oracle_faults=0)
        wrong = {
            k: observed.get(k)
            for k, v in want.items()
            if type(observed.get(k)) is not int or observed.get(k) != v
        }
        if wrong:
            return f"expected {want}, observed {wrong}"
        if observed.get("first_divergence") is not None:
            return f"non-null first_divergence={observed['first_divergence']!r}"
        outcome_keys = ("commits", "aborts", "home_first_revoked", "receiver_first_stale")
        if any(k in observed for k in outcome_keys):
            vals = [observed.get(k) for k in outcome_keys]
            if (
                any(type(v) is not int or v < 0 for v in vals)
                or vals[0] + vals[1] != seeds
                or vals[2] + vals[3] != seeds
            ):
                return f"outcome totals do not cover seeds={seeds}: {dict(zip(outcome_keys, vals))}"
        if "coverage_sha256" in observed:
            cov = observed["coverage_sha256"]
            if not isinstance(cov, str) or not re.fullmatch(r"[0-9a-f]{64}", cov) or cov == "0" * 64:
                return f"invalid coverage_sha256={cov!r}"
        if "seed_start" in observed and (type(observed["seed_start"]) is not int or observed["seed_start"] != 0):
            return f"invalid seed_start={observed['seed_start']!r}"
        if "steps_per_seed" in observed and (
            type(observed["steps_per_seed"]) is not int or observed["steps_per_seed"] != STEPS_PER_SEED
        ):
            return f"invalid steps_per_seed={observed['steps_per_seed']!r}"
        if "target" in observed and observed["target"] != TARGET_IDENTITY:
            return f"wrong target={observed['target']!r}"
        if "permitted_divergences" in observed and observed["permitted_divergences"] != []:
            return f"unexpected permitted_divergences={observed['permitted_divergences']!r}"
        if "seed_records" in observed:
            res = verify_seed_records(
                observed["seed_records"],
                page_size=want["page_size"],
                expected_seeds=seeds,
                expected_coverage_sha256=observed.get("coverage_sha256"),
                claimed_counts=observed,
            )
            if res["status"] != "passed":
                return f"seed_records mismatch: {res['first_mismatch']}"
    elif name == "divergences":
        reg = observed.get("registry") or {}
        campaign = observed.get("campaign") or {}
        controls = observed.get("seeded_controls")
        if (
            not isinstance(reg, dict) or reg.get("status") != "passed"
            or not isinstance(campaign, dict) or campaign.get("status") != "passed"
            or observed.get("independence_errors") != []
            or not isinstance(controls, list) or not controls
            or not all(isinstance(c, dict) and c.get("caught") is True for c in controls)
        ):
            return "registry, campaign, independence or seeded controls did not pass"
    return None


def match_inventory(cells: list[dict], trees: set[str], runs: set[str], seeds: int) -> list[dict[str, object]]:
    """Return every mismatch in inventory order; an empty list is a match."""
    if type(seeds) is not int or seeds < 1:
        return [dict(code="InvalidSeedCount", scope="nucleus", name="*",
                     expected="positive integer seeds", observed=seeds, replay=None)]
    out: list[dict[str, object]] = []
    valid_trees = {t for t in trees if isinstance(t, str) and t and t != "unbound"}
    valid_runs = {r for r in runs if isinstance(r, str) and r}

    def bad(code: str, cell: dict, expected: object, observed: object) -> None:
        out.append(dict(code=code, scope=cell.get("scope"), name=cell.get("name"),
                        expected=expected, observed=observed, replay=cell.get("replay")))

    counts: Counter = Counter()
    for cell in cells:
        if not isinstance(cell, dict):
            out.append(dict(code="ForeignCell", scope=None, name=None,
                            expected="cell dict", observed=type(cell).__name__, replay=None))
            continue
        scope, name = cell.get("scope"), cell.get("name")
        if not isinstance(scope, str) or not isinstance(name, str):
            out.append(dict(code="ForeignCell", scope=scope if isinstance(scope, str) else None,
                            name=name if isinstance(name, str) else None,
                            expected="an identity in the frozen inventory",
                            observed=f"{type(scope).__name__} {type(name).__name__}",
                            replay=cell.get("replay")))
            continue
        identity = (scope, name)
        producer = EXPECTED.get(identity)
        if producer is None:
            bad("ForeignCell", cell, "an identity in the frozen inventory", f"{identity[0]} {identity[1]}")
            continue
        counts[identity] += 1
        if cell.get("producer") != producer:
            # The model-only readiness receipt can never stand for a product or a Nucleus result.
            code = "ReadinessSubstituted" if cell.get("producer") == READINESS else "WrongProducer"
            bad(code, cell, producer, cell.get("producer"))
            continue
        run_val = cell.get("run")
        if not isinstance(run_val, str) or not run_val or run_val not in valid_runs:
            bad("StaleResult", cell, "a run launched by this integration", run_val)
            continue
        tree_val = cell.get("tree")
        if not isinstance(tree_val, str) or tree_val not in valid_trees:
            bad("StaleResult", cell, "this checkout's tree", tree_val)
            continue
        binaries = cell.get("binaries")
        if not isinstance(binaries, dict) or not binaries:
            bad("StaleBinary", cell, "non-empty binaries metadata dict",
                "empty" if isinstance(binaries, dict) else type(binaries).__name__)
            continue
        stale = sorted(
            bname for bname, rec in binaries.items()
            if not isinstance(rec, dict) or rec.get("stale") is not False
        )
        if stale:
            bad("StaleBinary", cell, "binaries built after their sources", stale)
            continue
        # Never trust a newer timestamp over a mismatched, empty, or all-zero transitive source closure digest!
        bad_digest = sorted(
            bname for bname, rec in binaries.items()
            if isinstance(rec, dict)
            and rec.get("expected_source_digest") is not None
            and not (
                isinstance(rec.get("expected_source_digest"), str)
                and re.fullmatch(r"[0-9a-f]{64}", rec["expected_source_digest"]) is not None
                and rec["expected_source_digest"] != "0" * 64
                and rec.get("source_closure_sha256") == rec["expected_source_digest"]
            )
        )
        if bad_digest:
            bad("StaleSourceDigest", cell, "matching transitive source closure digest", bad_digest)
            continue
        problem = cell_problem(identity, cell, seeds)
        if problem is not None:
            passed = cell.get("cases_passed")
            empty = identity[0] == "product" and (type(passed) is not int or passed <= 0)
            bad("EmptyResult" if empty else "FailedResult", cell, "passed", problem)
    # Keep 4 KiB and 16 KiB coverage commitments distinct even when summary counts match.
    valid_granule_names = {f"objects-v1/{s}" for s in PAGE_SIZES}
    covs_seen: dict[int, str] = {}
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("scope") != "nucleus":
            continue
        cname = cell.get("name")
        if isinstance(cname, str) and cname in valid_granule_names:
            obs = cell.get("observed")
            if isinstance(obs, dict) and isinstance(obs.get("coverage_sha256"), str):
                sz = int(cname.split("/")[1])
                cov = obs["coverage_sha256"]
                if cov and cov != "0" * 64:
                    for other_sz, other_cov in covs_seen.items():
                        if other_sz != sz and other_cov == cov:
                            bad("DuplicateGranuleCoverage", cell, f"distinct coverage_sha256 from {other_sz}", cov)
                    covs_seen[sz] = cov
    for identity in EXPECTED:
        n = counts[identity]
        if n != 1:
            out.append(dict(code="MissingResult" if n == 0 else "DuplicateResult", scope=identity[0],
                            name=identity[1], expected=1, observed=n, replay=None))
    order = {identity: i for i, identity in enumerate(EXPECTED)}
    out.sort(key=lambda m: order.get((m["scope"], m["name"]), len(order)))
    return out


def run_cli(cmd: list[str], timeout: int = 1800) -> tuple[int | None, dict | None, bytes, int]:
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, None, b"", int((time.monotonic() - started) * 1000)
    except OSError:
        return None, None, b"", int((time.monotonic() - started) * 1000)
    try:
        report = base._strict_json_loads(proc.stdout)
    except (ValueError, UnicodeDecodeError, RecursionError):
        report = None
    elapsed = int((time.monotonic() - started) * 1000)
    return proc.returncode, report if isinstance(report, dict) else None, proc.stdout, elapsed


def divergence_test_log(test_bin: Path, out: Path) -> tuple[int | None, Path]:
    """Run the fos-reference divergences harness and write a cargo-shaped log for the checker.

    The banner names the harness binary itself; check_divergences pairs it with the result block,
    so a renamed or foreign binary leaves the registered tests unexecuted."""
    try:
        proc = subprocess.run([str(test_bin), "--test-threads=1"], cwd=ROOT, capture_output=True,
                              text=True, timeout=900, check=False)
    except subprocess.TimeoutExpired:
        return 124, out
    except OSError:
        return None, out
    out.write_text(f"     Running tests/divergences.rs ({test_bin})\n{proc.stdout}", encoding="utf-8")
    return proc.returncode, out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.11 G0 integration with LAB.04, NUC.01 and NUC.02 (fos-46o)")
    parser.add_argument("--unit", action="store_true", help="run the inventory matcher unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--seeds", type=int, default=16384, help="objects-v1 seeds per page size")
    parser.add_argument("--object-bin", type=Path, default=DEBUG / "fos-nucleus-object")
    parser.add_argument("--region-bin", type=Path, default=DEBUG / "fos-nucleus-region")
    parser.add_argument("--frame-sync-bin", type=Path, default=DEBUG / "fos-frame-sync")
    parser.add_argument("--refine-bin", type=Path, default=DEBUG / "fos-refine")
    parser.add_argument("--oracle-bin", type=Path, default=DEBUG / "fos-oracle-readiness")
    parser.add_argument("--oracle-tests-bin", type=Path, help="compiled fos-oracle-readiness lab04_lab11 harness")
    parser.add_argument("--divergences-tests-bin", type=Path, help="compiled fos-reference divergences harness")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab11IntegrationUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    run_id = f"lab11-int-{uuid.uuid4().hex[:8]}"
    bins = {"object": args.object_bin, "region": args.region_bin, "frame-sync": args.frame_sync_bin,
            "refine": args.refine_bin, "oracle": args.oracle_bin, "oracle-tests": args.oracle_tests_bin,
            "divergences-tests": args.divergences_tests_bin}
    missing = sorted(name for name, p in bins.items() if p is None or not p.is_file())
    if missing or args.seeds < 1:
        print(json.dumps(dict(status="did-not-run", run=run_id,
                              error=f"binary not found: {missing}" if missing else "seeds must be positive"), indent=2))
        return 2
    out_dir = base.scratch_dir(run_id, "lab11-integration")
    trees = base.tree_identities()
    full_tree = base.git("rev-parse", "HEAD^{tree}")
    crates = {"object": ["crates/nucleus/fos-nucleus-object"], "region": ["crates/nucleus/fos-nucleus-region"],
              "frame-sync": ["crates/frame/fos-frame-sync"], "refine": ["crates/lab/fos-refine"],
              "oracle": ["crates/lab/fos-oracle-readiness"], "oracle-tests": ["crates/lab/fos-oracle-readiness"],
              "divergences-tests": ["crates/lab/fos-reference"]}
    extras = {
        "oracle-tests": [ROOT / "crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs"],
        "divergences-tests": [ROOT / DIVERGENCE_TESTS, ROOT / REGISTRY],
        "refine": [ROOT / REGISTRY, ROOT / DIVERGENCE_TESTS],
    }
    records = {}
    for name, path in bins.items():
        rec = base.binary_record(path.resolve(), [ROOT / c for c in crates[name]])
        closure_dig = source_closure_digest([ROOT / c for c in crates[name]], extras.get(name))
        rec["source_closure_sha256"] = closure_dig
        rec["expected_source_digest"] = closure_dig
        rec["target"] = f"{platform.machine()}-{platform.system().lower()}"
        rec["features"] = "default"
        records[name] = rec
    for name, source in (("oracle-tests", "crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs"),
                         ("divergences-tests", DIVERGENCE_TESTS)):
        records[name]["stale"] |= bins[name].stat().st_mtime < (ROOT / source).stat().st_mtime

    events: list[dict] = []
    cells: list[dict] = []
    runs: set[str] = {run_id}
    unrun: list[str] = []
    seeds = str(args.seeds)
    commands = {
        "LAB.04": (["python3", "-IB", PRODUCTS["LAB.04"], "--seeds", seeds,
                    "--oracle-tests-bin", str(bins["oracle-tests"]), "--frame-sync-bin", str(bins["frame-sync"]),
                    "--object-bin", str(bins["object"]), "--region-bin", str(bins["region"]),
                    "--refine-bin", str(bins["refine"]), "--oracle-bin", str(bins["oracle"])],
                   ["frame-sync", "object", "region", "refine", "oracle", "oracle-tests"]),
        "NUC.01": (["python3", "-IB", PRODUCTS["NUC.01"], "--lane", "simulated", "--bin", str(bins["object"])],
                   ["object"]),
        "NUC.02": (["python3", "-IB", PRODUCTS["NUC.02"], "--lane", "simulated", "--scope", "all",
                    "--seeds", seeds, "--region-bin", str(bins["region"]), "--refine-bin", str(bins["refine"])],
                   ["region", "refine"]),
    }
    for subject, (cmd, used) in commands.items():
        rc, summary, stderr, elapsed = base.run_json(cmd, timeout=3600)
        res = (
            "did-not-run"
            if (rc == 2 or rc is None)
            else ("failed" if (rc != 0 or summary is None) else summary.get("status", "failed"))
        )
        events.append(dict(cell=f"product/{subject}", command=cmd, elapsed_ms=elapsed, returncode=rc,
                           subject_digest=base.digest(summary) if summary else None, observed=summary,
                           stderr_tail=stderr, result=res))
        if rc == 2 or rc is None:
            unrun.append(subject)
            continue
        if summary is None:
            continue
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        total = summary.get("cases_expected", summary.get("cases_total", summary.get("cells_expected")))
        passed = summary.get("cases_passed", summary.get("cells_matched"))
        cells.append(dict(scope="product", name=subject, producer=PRODUCTS[subject], run=summary.get("run"),
                          tree=summary.get("tree"), status="failed" if rc != 0 else summary.get("status"),
                          cases_passed=passed, cases_total=total,
                          gaps=summary.get("gaps", summary.get("failures", [])),
                          binaries={name: records[name] for name in used}, replay=" ".join(cmd)))

    ready_events = out_dir / "lab11-readiness-events.jsonl"
    ready_cmd = ["python3", "-IB", READINESS, "--bin", str(bins["oracle"]), "--tree", full_tree or "unbound",
                 "--events", str(ready_events)]
    rc, summary, stderr, elapsed = base.run_json(ready_cmd, timeout=900)
    res = (
        "did-not-run"
        if (rc == 2 or rc is None)
        else ("failed" if (rc != 0 or summary is None) else summary.get("status", "failed"))
    )
    events.append(dict(cell="readiness/LAB.11", command=ready_cmd, elapsed_ms=elapsed, returncode=rc,
                       subject_digest=base.digest(summary) if summary else None, observed=summary,
                       stderr_tail=stderr, result=res))
    if rc == 2 or rc is None:
        unrun.append("LAB.11 readiness")
    elif summary is not None:
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        cells.append(dict(scope="readiness", name="LAB.11", producer=READINESS, run=summary.get("run"),
                          tree=summary.get("tree"), status="failed" if rc != 0 else summary.get("status"),
                          binaries={"oracle": records["oracle"]}, replay=" ".join(ready_cmd)))

    context = dict(run=run_id, tree=full_tree, binaries={"refine": records["refine"]})
    hand_cmd = [str(bins["refine"]), "hand-worked"]
    rc, hand, raw, elapsed = run_cli(hand_cmd)
    hand_res = (
        "did-not-run"
        if rc is None
        else ("failed" if (rc != 0 or hand is None) else hand.get("status", "failed"))
    )
    events.append(dict(cell="nucleus/hand-worked", command=hand_cmd, returncode=rc, elapsed_ms=elapsed,
                       subject_digest=base.sha256_bytes(raw), observed=hand,
                       result=hand_res))
    if rc is None:
        unrun.append(HAND_WORKED)
    elif hand is not None:
        hand_status = (
            "failed"
            if rc != 0
            else (hand.get("status") if hand.get("check") == "hand-worked-diff" else "foreign-report")
        )
        cells.append(dict(context, scope="nucleus", name="hand-worked", producer=HAND_WORKED,
                          status=hand_status, observed=hand, replay=" ".join(hand_cmd)))

    campaign_paths: dict[int, Path] = {}
    for size in PAGE_SIZES:
        cmd = [str(bins["refine"]), "objects-v1", seeds, str(size)]
        rc, report, raw, elapsed = run_cli(cmd, timeout=3600)
        path = out_dir / f"objects-v1-{size}.json"
        path.write_bytes(raw)
        campaign_paths[size] = path
        observed = {k: (report or {}).get(k) for k in ("check", "status", "page_size", "seed_start", "seeds",
                                                        "steps_per_seed", "total_steps", "commits", "aborts",
                                                        "home_first_revoked", "receiver_first_stale",
                                                        "divergences", "oracle_faults", "target",
                                                        "permitted_divergences", "coverage_sha256",
                                                        "first_divergence")}
        camp_res = (
            "did-not-run"
            if rc is None
            else ("failed" if (rc != 0 or report is None) else report.get("status", "failed"))
        )
        events.append(dict(cell=f"nucleus/objects-v1/{size}", command=cmd, returncode=rc, elapsed_ms=elapsed,
                           subject_digest=base.sha256_bytes(raw), observed=observed,
                           result=camp_res))
        if rc is None:
            unrun.append(f"{OBJECTS_V1} {size}")
            continue
        if report is None:
            continue
        ok = report.get("check") == "objects-v1-diff"
        camp_status = "failed" if rc != 0 else (report.get("status") if ok else "foreign-report")
        cells.append(dict(context, scope="nucleus", name=f"objects-v1/{size}", producer=OBJECTS_V1,
                          status=camp_status, observed=observed, replay=" ".join(cmd)))

    test_rc, test_log = divergence_test_log(bins["divergences-tests"], out_dir / "divergences-test.log")
    div_cmd = ["python3", "-IB", DIVERGENCES, "--test-log", str(test_log), "--seeds", seeds,
               "--refine-4k-json", str(campaign_paths.get(4096, out_dir / "missing")),
               "--refine-16k-json", str(campaign_paths.get(16384, out_dir / "missing"))]
    rc, div, stderr, elapsed = base.run_json(div_cmd, timeout=900)
    div_res = (
        "did-not-run"
        if (rc == 2 or rc is None or test_rc is None)
        else ("failed" if (rc != 0 or test_rc != 0 or div is None) else div.get("status", "failed"))
    )
    events.append(dict(cell="nucleus/divergences", command=div_cmd, returncode=rc, elapsed_ms=elapsed,
                       harness_returncode=test_rc, subject_digest=base.digest(div) if div else None,
                       observed=div, stderr_tail=stderr, result=div_res))
    if rc == 2 or rc is None or test_rc is None:
        unrun.append(DIVERGENCES)
    elif div is not None:
        div_status = (
            f"harness exit {test_rc}"
            if test_rc != 0
            else ("failed" if rc != 0 else div.get("status"))
        )
        cells.append(dict(scope="nucleus", name="divergences", producer=DIVERGENCES, run=run_id, tree=full_tree,
                          status=div_status, observed=div,
                          binaries={"divergences-tests": records["divergences-tests"], "refine": records["refine"]},
                          replay=" ".join(div_cmd)))

    mismatches = match_inventory(cells, trees, runs, args.seeds)
    events.append(dict(cell="inventory", observed=dict(cells=cells), result="matched" if not mismatches else "mismatch",
                       first_mismatch=mismatches[0] if mismatches else None, mismatches=mismatches))

    # The model-only readiness receipt cannot stand for a product or for the Nucleus comparison.
    controls = {}
    source = next((c for c in cells if c["scope"] == "readiness"), None)
    for label, target in {"readiness-for-product": ("product", "NUC.02"),
                          "readiness-for-hand-worked": ("nucleus", "hand-worked")}.items():
        swapped = [c for c in cells if (c["scope"], c["name"]) != target]
        if source is not None:
            swapped.append(dict(source, scope=target[0], name=target[1]))
        codes = [(m["code"], m["scope"], m["name"]) for m in match_inventory(swapped, trees, runs, args.seeds)]
        controls[label] = source is not None and ("ReadinessSubstituted", *target) in codes
        events.append(dict(cell=f"substitution/{label}", observed=codes,
                           result="rejected" if controls[label] else "accepted"))

    # Replay in fresh processes; one perturbed campaign event must be named with what differs.
    replays = []
    for cmd in (hand_cmd, [str(bins["refine"]), "objects-v1", "64", "4096"]):
        try:
            outs = [subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=900, check=False) for _ in range(2)]
            replays.append(dict(
                command=cmd,
                identical=(
                    outs[0].stdout == outs[1].stdout
                    and outs[0].returncode == outs[1].returncode == 0
                    and len(outs[0].stdout) > 0
                ),
                sha256=base.sha256_bytes(outs[0].stdout),
            ))
        except (subprocess.TimeoutExpired, OSError) as exc:
            replays.append(dict(command=cmd, identical=False, error=type(exc).__name__, sha256=base.sha256_bytes(b"")))
    trial = [dict(c, observed=dict(c.get("observed") or {}, divergences=1))
             if (c["scope"], c["name"]) == ("nucleus", "objects-v1/4096") else c for c in cells]
    first = next(iter(match_inventory(trial, trees, runs, args.seeds)), None)
    replays.append(dict(command=["perturb", "objects-v1/4096 reports one divergence"],
                        identical=first is not None and (first["code"], first["scope"], first["name"])
                        == ("FailedResult", "nucleus", "objects-v1/4096") and "divergences" in str(first["observed"]),
                        first_difference=first))
    for rep in replays:
        events.append(dict(cell="replay", observed=rep, result="passed" if rep["identical"] else "failed"))

    for step, ev in enumerate(events, start=1):
        ev.update(run=run_id, attempt=1, step=step, tree=full_tree)
    events_path = out_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True, default=str) + "\n")

    failures = ([f"{m['code']} {m['scope']} {m['name']}" for m in mismatches]
                + [e["cell"] for e in events if e.get("result") == "failed"]
                + [f"substitution accepted: {label}" for label, ok in controls.items() if not ok])
    status, rc = (("failed", 1) if failures else ("did-not-run", 2) if unrun else ("passed", 0))
    promotion_eligible = (args.seeds == FULL_G0_SEEDS and status == "passed")
    run_scope = "g0_full_campaign" if args.seeds == FULL_G0_SEEDS else "developer_short_diagnostic"
    g_verdicts = granule_verdicts(cells, trees, runs, required_seeds=FULL_G0_SEEDS)
    print(json.dumps(dict(
        status=status, run=run_id, tree=full_tree, target=f"{platform.machine()}-{platform.system().lower()}",
        embedding="Simulated", evidence_class="Simulated+Differential",
        run_scope=run_scope, promotion_eligible=promotion_eligible,
        granule_verdicts_g0=g_verdicts, cells_expected=len(EXPECTED),
        cells_matched=len(EXPECTED) - len({(m["scope"], m["name"]) for m in mismatches}),
        operations_compared={size: args.seeds * STEPS_PER_SEED for size in PAGE_SIZES},
        mismatches=mismatches, first_mismatch=mismatches[0] if mismatches else None,
        substitutions_rejected=controls, replays=replays, unrun=unrun, failures=failures, binaries=records,
        fixture_sha256={str(p.relative_to(ROOT)): base.sha256_bytes(p.read_bytes())
                        for p in (Path(__file__).resolve(), Path(base.__file__).resolve(), ROOT / REGISTRY,
                                  ROOT / DIVERGENCE_TESTS)},
        replay_command=" ".join(["python3", "-IB", "scripts/test_lab11_integration.py",
                                 *(argv if argv is not None else sys.argv[1:])]),
        events_path=str(events_path),
    ), indent=2, sort_keys=True, default=str))
    return rc


def _inventory(seeds: int = 8) -> tuple[list[dict], set[str], set[str]]:
    cells = []
    for (scope, name), producer in EXPECTED.items():
        cell = dict(scope=scope, name=name, producer=producer, run="r1", tree="t" * 12, status="passed",
                    binaries={"bin": dict(stale=False)})
        if scope == "product":
            cell.update(cases_passed=4, cases_total=4, gaps=[])
        elif name == "hand-worked":
            cell["observed"] = dict(page_sizes=list(PAGE_SIZES), seeded_faults_caught=[*SEEDED, "Budget"])
        elif name.startswith("objects-v1/"):
            sz = int(name.split("/")[1])
            cell["observed"] = dict(
                page_size=sz, seed_start=0, seeds=seeds, steps_per_seed=STEPS_PER_SEED,
                total_steps=seeds * STEPS_PER_SEED, divergences=0, oracle_faults=0,
                target=TARGET_IDENTITY, permitted_divergences=[],
                coverage_sha256=("a" if sz == 4096 else "b") * 64,
            )
        elif name == "divergences":
            cell["observed"] = dict(registry=dict(status="passed"), campaign=dict(status="passed"),
                                    independence_errors=[], seeded_controls=[dict(caught=True)])
        cells.append(cell)
    return cells, {"t" * 12}, {"r1"}


def _find(cells: list[dict], scope: str, name: str) -> int:
    return next(i for i, c in enumerate(cells) if (c["scope"], c["name"]) == (scope, name))


class Lab11IntegrationUnitTests(unittest.TestCase):
    def codes(self, cells: list[dict], trees: set[str], runs: set[str], seeds: int = 8) -> list[tuple]:
        return [(m["code"], m["scope"], m["name"]) for m in match_inventory(cells, trees, runs, seeds)]

    def test_complete_current_inventory_matches(self) -> None:
        self.assertEqual(self.codes(*_inventory()), [])
        self.assertEqual(len(EXPECTED), 3 + 1 + 1 + len(PAGE_SIZES) + 1)

    def test_missing_and_duplicate_identities_are_named(self) -> None:
        cells, trees, runs = _inventory()
        del cells[_find(cells, "nucleus", "objects-v1/16384")]
        cells.append(dict(cells[_find(cells, "product", "NUC.01")]))
        self.assertEqual(self.codes(cells, trees, runs), [("DuplicateResult", "product", "NUC.01"),
                                                          ("MissingResult", "nucleus", "objects-v1/16384")])

    def test_readiness_receipt_cannot_stand_for_product_or_nucleus(self) -> None:
        for target in (("product", "NUC.02"), ("nucleus", "hand-worked"), ("nucleus", "objects-v1/4096")):
            cells, trees, runs = _inventory()
            donor = cells[_find(cells, "readiness", "LAB.11")]
            cells[_find(cells, *target)] = dict(donor, scope=target[0], name=target[1])
            self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", *target)])

    def test_stale_tree_run_and_binary_are_named(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "LAB.04")]["tree"] = "u" * 12
        cells[_find(cells, "readiness", "LAB.11")]["run"] = "r0"
        cells[_find(cells, "nucleus", "divergences")]["binaries"] = {"divergences-tests": dict(stale=True)}
        self.assertEqual(self.codes(cells, trees, runs), [("StaleResult", "product", "LAB.04"),
                                                          ("StaleResult", "readiness", "LAB.11"),
                                                          ("StaleBinary", "nucleus", "divergences")])
        cells_u, trees_u, runs_u = _inventory()
        cells_u[_find(cells_u, "product", "LAB.04")]["tree"] = "unbound"
        cells_u[_find(cells_u, "nucleus", "divergences")]["binaries"] = {"divergences-tests": {}}
        self.assertEqual(self.codes(cells_u, trees_u | {"unbound"}, runs_u),
                         [("StaleResult", "product", "LAB.04"), ("StaleBinary", "nucleus", "divergences")])
        # Empty or missing binaries metadata must fail closed as StaleBinary (cannot bypass digest check).
        cells_nb, trees_nb, runs_nb = _inventory()
        cells_nb[_find(cells_nb, "product", "LAB.04")]["binaries"] = {}
        cells_nb[_find(cells_nb, "nucleus", "objects-v1/4096")]["binaries"] = None
        cells_nb[_find(cells_nb, "readiness", "LAB.11")].pop("binaries", None)
        self.assertEqual(
            self.codes(cells_nb, trees_nb, runs_nb),
            [
                ("StaleBinary", "product", "LAB.04"),
                ("StaleBinary", "readiness", "LAB.11"),
                ("StaleBinary", "nucleus", "objects-v1/4096"),
            ],
        )

    def test_foreign_wrong_producer_failed_and_empty_cells_never_pass(self) -> None:
        cells, trees, runs = _inventory()
        cells.append(dict(cells[0], scope="nucleus", name="objects-v2/4096"))
        cells[_find(cells, "nucleus", "hand-worked")]["producer"] = OBJECTS_V1
        cells[_find(cells, "readiness", "LAB.11")]["status"] = "failed"
        cells[_find(cells, "product", "NUC.02")].update(cases_passed=0, cases_total=0)
        self.assertEqual(self.codes(cells, trees, runs), [("EmptyResult", "product", "NUC.02"),
                                                          ("FailedResult", "readiness", "LAB.11"),
                                                          ("WrongProducer", "nucleus", "hand-worked"),
                                                          ("ForeignCell", "nucleus", "objects-v2/4096")])

    def test_campaign_needs_every_operation_and_no_difference(self) -> None:
        good = _inventory()[0][_find(_inventory()[0], "nucleus", "objects-v1/4096")]["observed"]
        for change in (dict(divergences=1), dict(divergences=False), dict(oracle_faults=1),
                       dict(oracle_faults=False), dict(seeds=4), dict(total_steps=511),
                       dict(page_size=16384)):
            cells, trees, runs = _inventory()
            cells[_find(cells, "nucleus", "objects-v1/4096")]["observed"] = dict(good, **change)
            self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "nucleus", "objects-v1/4096")],
                             change)
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "NUC.02")].update(cases_passed=True, cases_total=True)
        self.assertEqual(self.codes(cells, trees, runs), [("EmptyResult", "product", "NUC.02")])
        cells, trees, runs = _inventory()
        self.assertEqual(self.codes(cells, trees, runs, seeds=16384),
                         [("FailedResult", "nucleus", "objects-v1/4096"),
                          ("FailedResult", "nucleus", "objects-v1/16384")])

    def test_hand_worked_needs_both_page_sizes_and_each_seeded_fault(self) -> None:
        for observed in (dict(page_sizes=[4096], seeded_faults_caught=list(SEEDED)),
                         dict(page_sizes=[4096.0, 16384.0], seeded_faults_caught=list(SEEDED)),
                         dict(page_sizes=list(PAGE_SIZES), seeded_faults_caught=["Rights", "Quiescence"])):
            cells, trees, runs = _inventory()
            cells[_find(cells, "nucleus", "hand-worked")]["observed"] = observed
            self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "nucleus", "hand-worked")])

    def test_divergence_cell_needs_registry_campaign_independence_and_controls(self) -> None:
        good = _inventory()[0][_find(_inventory()[0], "nucleus", "divergences")]["observed"]
        for change in (dict(registry=dict(status="failed")), dict(campaign=None),
                       dict(independence_errors=["fos_nucleus import"]),
                       dict(independence_errors=None),
                       dict(seeded_controls=[dict(caught=True), dict(caught=False)]),
                       dict(seeded_controls=[dict(caught="false")])):
            cells, trees, runs = _inventory()
            cells[_find(cells, "nucleus", "divergences")]["observed"] = dict(good, **change)
            self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "nucleus", "divergences")], change)

    def test_test_log_banner_names_the_harness_binary(self) -> None:
        text = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("Running tests/divergences.rs ({test_bin})", text)
        banner = re.compile(r"^\s*Running (.+) \(.*/([\w-]+)-[0-9a-f]+\)\s*$")
        self.assertTrue(banner.match("     Running tests/divergences.rs (/x/deps/divergences-0a1b2c)"))
        self.assertFalse(banner.match("     Running tests/divergences.rs (/x/deps/renamed)"))

    def test_newer_timestamp_cannot_override_wrong_transitive_source_digest(self) -> None:
        # fos-yoqv9 / fos-ldap6: even when mtime looks fresh (`stale=False`), a mismatched
        # transitive source closure digest (e.g. changed fos-lab/src/crashpack.rs) is refused!
        cells, trees, runs = _inventory(seeds=FULL_G0_SEEDS)
        cells[_find(cells, "nucleus", "objects-v1/4096")]["binaries"] = {
            "refine": dict(
                stale=False,
                source_closure_sha256="1" * 64,
                expected_source_digest="2" * 64,
                target="aarch64-darwin",
                features="default",
            )
        }
        self.assertEqual(
            self.codes(cells, trees, runs, seeds=FULL_G0_SEEDS),
            [("StaleSourceDigest", "nucleus", "objects-v1/4096")],
        )
        # Real closure digest is deterministic and changes if any transitive file changes.
        d1 = source_closure_digest([ROOT / "crates/lab/fos-refine"], [ROOT / REGISTRY])
        d2 = source_closure_digest([ROOT / "crates/lab/fos-refine"], [ROOT / REGISTRY])
        d3 = source_closure_digest([ROOT / "crates/lab/fos-refine"])
        self.assertEqual(d1, d2)
        self.assertNotEqual(d1, d3)

    def test_short_16k_replacement_preserves_valid_4k_and_blocks_g0_promotion(self) -> None:
        # fos-ldap6: a genuine short 16 KiB run (e.g. 1 seed = 64 steps) passes its own local
        # diagnostic but fails G0 (16,384 seeds) while keeping the 4 KiB verdict passed!
        cells, trees, runs = _inventory(seeds=FULL_G0_SEEDS)
        short_16k = dict(
            page_size=16384, seed_start=0, seeds=1, steps_per_seed=64, total_steps=64,
            divergences=0, oracle_faults=0, target=TARGET_IDENTITY, permitted_divergences=[],
            coverage_sha256="c" * 64,
        )
        cells[_find(cells, "nucleus", "objects-v1/16384")]["observed"] = short_16k
        self.assertEqual(
            granule_verdicts(cells, trees, runs, required_seeds=FULL_G0_SEEDS),
            {4096: "passed", 16384: "failed"},
        )
        self.assertEqual(
            self.codes(cells, trees, runs, seeds=FULL_G0_SEEDS),
            [("FailedResult", "nucleus", "objects-v1/16384")],
        )

    def test_identical_coverage_digest_or_all_zero_receipt_rejected(self) -> None:
        # Even when summary counts match across 4 KiB and 16 KiB, coverage_sha256 must differ.
        cells, trees, runs = _inventory(seeds=FULL_G0_SEEDS)
        cells[_find(cells, "nucleus", "objects-v1/16384")]["observed"]["coverage_sha256"] = "a" * 64
        self.assertEqual(
            self.codes(cells, trees, runs, seeds=FULL_G0_SEEDS),
            [("DuplicateGranuleCoverage", "nucleus", "objects-v1/16384")],
        )
        cells_z, trees_z, runs_z = _inventory(seeds=FULL_G0_SEEDS)
        cells_z[_find(cells_z, "nucleus", "objects-v1/4096")]["observed"]["coverage_sha256"] = "0" * 64
        self.assertEqual(
            self.codes(cells_z, trees_z, runs_z, seeds=FULL_G0_SEEDS),
            [("FailedResult", "nucleus", "objects-v1/4096")],
        )

    def test_seed_records_reordering_duplicate_omit_truncation_swap_and_false_counts(self) -> None:
        # fos-yoqv9 / fos-ldap6: per-seed verification controls.
        recs = [
            dict(
                seed=i,
                steps=64,
                chain_sha256=hashlib.sha256(f"seed-{i}-4096".encode()).hexdigest(),
                committed=(i % 2 == 0),
                home_first_revoked=(i % 3 == 0),
            )
            for i in range(4)
        ]
        cov = compute_coverage_sha256(4096, 4, recs)
        # 1) Legitimate reordering of independent seed reports MUST verify identically!
        reordered = list(reversed(recs))
        ok = verify_seed_records(
            reordered, page_size=4096, expected_seeds=4,
            expected_coverage_sha256=cov, reference_records=recs,
            claimed_counts=dict(seeds=4, total_steps=256, commits=2, aborts=2,
                                home_first_revoked=2, receiver_first_stale=2),
        )
        self.assertEqual(ok["status"], "passed")
        self.assertEqual(ok["coverage_sha256"], cov)

        # 2) Equal count with duplicated seed 0 and omitted seed 3 -> DuplicateOrOmittedSeed!
        dup_omit = [recs[0], recs[1], recs[2], dict(recs[0])]
        r_dup = verify_seed_records(dup_omit, page_size=4096, expected_seeds=4)
        self.assertEqual(r_dup["status"], "failed")
        self.assertEqual(r_dup["first_mismatch"]["code"], "DuplicateOrOmittedSeed")

        # 3) Truncated terminal step (63 instead of 64) -> TruncatedTerminalStep!
        trunc = [*recs[:3], dict(recs[3], steps=63)]
        r_trunc = verify_seed_records(trunc, page_size=4096, expected_seeds=4)
        self.assertEqual(r_trunc["status"], "failed")
        self.assertEqual(r_trunc["first_mismatch"]["code"], "TruncatedTerminalStep")

        # 4) All-zero receipt -> AllZeroOrInvalidSeedDigest!
        zero = [dict(recs[0], chain_sha256="0" * 64), *recs[1:]]
        r_zero = verify_seed_records(zero, page_size=4096, expected_seeds=4)
        self.assertEqual(r_zero["status"], "failed")
        self.assertEqual(r_zero["first_mismatch"]["code"], "AllZeroOrInvalidSeedDigest")

        # 5) Exchange two complete same-length per-seed histories under unchanged summary counts -> SeedHistoryMismatch!
        swapped = [
            dict(recs[0], chain_sha256=recs[2]["chain_sha256"]),
            recs[1],
            dict(recs[2], chain_sha256=recs[0]["chain_sha256"]),
            recs[3],
        ]
        r_swap = verify_seed_records(
            swapped, page_size=4096, expected_seeds=4,
            expected_coverage_sha256=cov, reference_records=recs,
        )
        self.assertEqual(r_swap["status"], "failed")
        self.assertEqual(r_swap["first_mismatch"]["code"], "SeedHistoryMismatch")
        self.assertEqual(r_swap["first_mismatch"]["seed"], 0)

        # 6) False caller-supplied count cannot override independent terminal seed data!
        r_count = verify_seed_records(
            recs, page_size=4096, expected_seeds=4,
            claimed_counts=dict(seeds=4, total_steps=256, commits=3, aborts=1),
        )
        self.assertEqual(r_count["status"], "failed")
        self.assertEqual(r_count["first_mismatch"]["code"], "FalseCallerCount")

        # 7) fos-yoqv9 / fos-ldap6 exhaustive 864-case combinatorial matrix per page size (4096 & 16384):
        #    Commits belong to seeds {0, 2}, home-first revocations to {0, 3}.
        #    Hold reference, per-seed chain_sha256 history, and totals fixed.
        #    Cross all 24 row permutations x 6 commit pairs x 6 revocation pairs = 864 inputs per size:
        #    EXACTLY 24 pure permutations pass; EXACTLY 840 wrong associations fail at the exact
        #    canonical first differing (seed, field). Also verify 96 structural negatives per size!
        ref_commits = {0, 2}
        ref_revoked = {0, 3}
        all_perms = list(itertools.permutations(range(4)))
        all_pairs = list(itertools.combinations(range(4), 2))
        self.assertEqual(len(all_perms), 24)
        self.assertEqual(len(all_pairs), 6)

        for ps in PAGE_SIZES:
            ref_ps = [
                dict(
                    page_size=ps,
                    seed=i,
                    steps=64,
                    chain_sha256=hashlib.sha256(f"seed-{i}-{ps}".encode()).hexdigest(),
                    committed=(i in ref_commits),
                    home_first_revoked=(i in ref_revoked),
                )
                for i in range(4)
            ]
            cov_ps = compute_coverage_sha256(ps, 4, ref_ps)
            fixed_totals = dict(seeds=4, total_steps=256, commits=2, aborts=2,
                                home_first_revoked=2, receiver_first_stale=2)

            passed_864 = 0
            rejected_840 = 0
            for perm in all_perms:
                for c_pair in all_pairs:
                    c_set = set(c_pair)
                    for r_pair in all_pairs:
                        r_set = set(r_pair)
                        cand = [
                            dict(
                                page_size=ps,
                                seed=s,
                                steps=64,
                                chain_sha256=ref_ps[s]["chain_sha256"],
                                committed=(s in c_set),
                                home_first_revoked=(s in r_set),
                            )
                            for s in perm
                        ]
                        res = verify_seed_records(
                            cand,
                            page_size=ps,
                            expected_seeds=4,
                            reference_records=ref_ps,
                            claimed_counts=fixed_totals,
                        )
                        if c_set == ref_commits and r_set == ref_revoked:
                            self.assertEqual(res["status"], "passed", (ps, perm, c_pair, r_pair, res))
                            self.assertEqual(res["evidence_scope"], "per_seed_verified_records")
                            self.assertEqual(res["coverage_sha256"], cov_ps)
                            passed_864 += 1
                        else:
                            self.assertEqual(res["status"], "failed", (ps, perm, c_pair, r_pair))
                            fm = res["first_mismatch"]
                            self.assertEqual(fm["code"], "SeedOutcomeMismatch")
                            self.assertEqual(fm["page_size"], ps)
                            # Compute expected canonical first differing (seed, field) independently!
                            want_seed, want_field = next(
                                (s, fld)
                                for s in range(4)
                                for fld, exp_v, obs_v in (
                                    ("committed", s in ref_commits, s in c_set),
                                    ("home_first_revoked", s in ref_revoked, s in r_set),
                                )
                                if exp_v != obs_v
                            )
                            self.assertEqual(fm["seed"], want_seed, (ps, perm, c_pair, r_pair, fm))
                            self.assertEqual(fm["field"], want_field, (ps, perm, c_pair, r_pair, fm))
                            # Coverage digest also independently rejects the outcome reassignment!
                            self.assertNotEqual(res["coverage_sha256"], cov_ps)
                            rejected_840 += 1

            self.assertEqual(passed_864, 24)
            self.assertEqual(rejected_840, 840)

            # All 4 structural negative classes MUST reject across ALL 24 row orders (96 per size)!
            for perm in all_perms:
                ordered = [dict(ref_ps[s]) for s in perm]
                # (a) Duplicate + omitted seed
                d_case = [dict(ordered[0]), dict(ordered[1]), dict(ordered[2]), dict(ordered[0])]
                self.assertEqual(
                    verify_seed_records(d_case, page_size=ps, expected_seeds=4, reference_records=ref_ps)["first_mismatch"]["code"],
                    "DuplicateOrOmittedSeed",
                )
                # (b) Truncated 63 steps
                t_case = [dict(r, steps=63) if r["seed"] == 3 else dict(r) for r in ordered]
                self.assertEqual(
                    verify_seed_records(t_case, page_size=ps, expected_seeds=4, reference_records=ref_ps)["first_mismatch"]["code"],
                    "TruncatedTerminalStep",
                )
                # (c) Non-Boolean outcome (int 1 instead of True)
                b_case = [dict(r, committed=1) if r["seed"] == 0 else dict(r) for r in ordered]
                self.assertEqual(
                    verify_seed_records(b_case, page_size=ps, expected_seeds=4, reference_records=ref_ps)["first_mismatch"]["code"],
                    "MalformedOutcomeFlag",
                )
                # (d) False commit count
                c_res = verify_seed_records(
                    ordered, page_size=ps, expected_seeds=4, reference_records=ref_ps,
                    claimed_counts=dict(fixed_totals, commits=3),
                )
                self.assertEqual(c_res["first_mismatch"]["code"], "FalseCallerCount")

    def test_verify_bounded_seed_records_e2e_uses_seed_records_key_and_fails_closed(self) -> None:
        from unittest import mock

        def make_payload(ps: int, *, key: str = "seed_records", bad_cov: bool = False) -> str:
            recs = [
                dict(
                    seed=i,
                    steps=64,
                    chain_sha256=hashlib.sha256(f"s-{i}-{ps}".encode()).hexdigest(),
                    committed=(i % 2 == 0),
                    home_first_revoked=(i % 2 == 1),
                )
                for i in range(2)
            ]
            cov = "0" * 64 if bad_cov else compute_coverage_sha256(ps, 2, recs)
            return json.dumps({
                "check": "objects-v1-seed-records",
                "status": "passed",
                "page_size": ps,
                "seed_start": 0,
                "seeds": 2,
                "steps_per_seed": 64,
                "total_steps": 128,
                "commits": 1,
                "aborts": 1,
                "home_first_revoked": 1,
                "receiver_first_stale": 1,
                "target": TARGET_IDENTITY,
                "permitted_divergences": [],
                "coverage_sha256": cov,
                key: recs,
            })

        def fake_ok(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            ps = int(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, make_payload(ps), "")

        fake_bin = Path(__file__).resolve()
        with mock.patch.object(subprocess, "run", side_effect=fake_ok):
            res = verify_bounded_seed_records_e2e(fake_bin, seeds=2)
        self.assertEqual(res["status"], "passed", res)
        self.assertIs(res["promotion_eligible"], False)

        # Wrong legacy key ("records" instead of "seed_records") or tampered target must fail.
        with mock.patch.object(
            subprocess, "run",
            side_effect=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, make_payload(int(cmd[-1]), key="records"), ""),
        ):
            self.assertEqual(verify_bounded_seed_records_e2e(fake_bin, seeds=2)["status"], "failed")
        with mock.patch.object(
            subprocess, "run",
            side_effect=lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd, 0, make_payload(int(cmd[-1])).replace(TARGET_IDENTITY, "forged-target"), ""
            ),
        ):
            self.assertEqual(verify_bounded_seed_records_e2e(fake_bin, seeds=2)["status"], "failed")

        # Duplicate JSON key or timeout must fail; OSError must report did-not-run.
        with mock.patch.object(
            subprocess, "run",
            side_effect=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, '{"status":"passed","status":"failed"}', ""),
        ):
            self.assertEqual(verify_bounded_seed_records_e2e(fake_bin, seeds=2)["status"], "failed")
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 60)):
            self.assertEqual(verify_bounded_seed_records_e2e(fake_bin, seeds=2)["status"], "failed")
        with mock.patch.object(subprocess, "run", side_effect=OSError("enoent")):
            self.assertEqual(verify_bounded_seed_records_e2e(fake_bin, seeds=2)["status"], "did-not-run")

    def test_malformed_foreign_granule_unhashable_faults_and_bad_reference_records_fail_closed(self) -> None:
        # Foreign nucleus cell `objects-v1/bad` must not crash int() in match_inventory.
        cells, trees, runs = _inventory()
        cells.append(dict(
            scope="nucleus", name="objects-v1/bad", producer=OBJECTS_V1,
            run="r1", tree="t" * 12, status="passed",
            observed=dict(coverage_sha256="e" * 64),
        ))
        self.assertEqual(self.codes(cells, trees, runs), [("ForeignCell", "nucleus", "objects-v1/bad")])

        # Unhashable dict inside hand-worked seeded_faults_caught must not raise TypeError.
        cells2, trees2, runs2 = _inventory()
        cells2[_find(cells2, "nucleus", "hand-worked")]["observed"] = dict(
            page_sizes=list(PAGE_SIZES), seeded_faults_caught=[{"bad": 1}]
        )
        self.assertEqual(self.codes(cells2, trees2, runs2), [("FailedResult", "nucleus", "hand-worked")])

        # Malformed reference_records (missing fields, duplicate seed, or non-bool flag) must return structured error.
        rec = dict(seed=0, steps=64, chain_sha256="a" * 64, committed=True, home_first_revoked=False)
        res = verify_seed_records([rec], page_size=4096, expected_seeds=1, reference_records=[dict(seed=0)])
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["first_mismatch"]["code"], "MalformedReferenceSeed")

        # Duplicate seed in reference_records must not silently overwrite an earlier mismatch!
        rec_b = dict(seed=0, steps=64, chain_sha256="b" * 64, committed=False, home_first_revoked=True)
        res_dup_ref = verify_seed_records([rec], page_size=4096, expected_seeds=1, reference_records=[rec_b, rec])
        self.assertEqual(res_dup_ref["status"], "failed")
        self.assertEqual(res_dup_ref["first_mismatch"]["code"], "MalformedReferenceRecords")
        self.assertTrue(res_dup_ref["errors"])

        # Early failure returns must always populate non-empty `errors`.
        bad_ps = verify_seed_records([rec], page_size=True, expected_seeds=1)  # type: ignore[arg-type]
        self.assertEqual(bad_ps["status"], "failed")
        self.assertEqual(len(bad_ps["errors"]), 1)
        bad_sc = verify_seed_records([rec], page_size=4096, expected_seeds=True)  # type: ignore[arg-type]
        self.assertEqual(bad_sc["status"], "failed")
        self.assertEqual(len(bad_sc["errors"]), 1)

        # Non-None first_divergence, invalid outcome totals, bool seeds, and all-zero expected_source_digest fail closed.
        cells_fd, trees_fd, runs_fd = _inventory()
        cells_fd[_find(cells_fd, "nucleus", "objects-v1/4096")]["observed"]["first_divergence"] = "seed=0 step=1"
        self.assertEqual(self.codes(cells_fd, trees_fd, runs_fd), [("FailedResult", "nucleus", "objects-v1/4096")])

        cells_oc, trees_oc, runs_oc = _inventory()
        cells_oc[_find(cells_oc, "nucleus", "objects-v1/4096")]["observed"].update(
            commits=1, aborts=1, home_first_revoked=4, receiver_first_stale=4
        )
        self.assertEqual(self.codes(cells_oc, trees_oc, runs_oc), [("FailedResult", "nucleus", "objects-v1/4096")])

        self.assertEqual(self.codes(*_inventory(), seeds=True), [("InvalidSeedCount", "nucleus", "*")])  # type: ignore[arg-type]

        cells_zd, trees_zd, runs_zd = _inventory()
        cells_zd[_find(cells_zd, "nucleus", "objects-v1/4096")]["binaries"] = {
            "refine": dict(stale=False, source_closure_sha256="0" * 64, expected_source_digest="0" * 64)
        }
        self.assertEqual(self.codes(cells_zd, trees_zd, runs_zd), [("StaleSourceDigest", "nucleus", "objects-v1/4096")])

    def test_non_string_run_malformed_gaps_and_missing_cli_fail_closed(self) -> None:
        from unittest import mock
        import oracle_readiness

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "NUC.01")]["run"] = ""
        cells[_find(cells, "product", "NUC.02")]["gaps"] = False
        self.assertEqual(
            self.codes(cells, trees, runs | {""}),
            [("StaleResult", "product", "NUC.01"), ("FailedResult", "product", "NUC.02")],
        )
        # Unhashable scope, name, and tree values must fail closed without raising TypeError.
        cells_uh, trees_uh, runs_uh = _inventory()
        cells_uh[_find(cells_uh, "product", "NUC.01")]["tree"] = ["t" * 12]
        cells_uh.append(dict(cells_uh[0], scope=["nucleus"], name={"k": "v"}))
        self.assertEqual(
            self.codes(cells_uh, trees_uh, runs_uh),
            [("StaleResult", "product", "NUC.01"), ("ForeignCell", None, None)],
        )
        self.assertEqual(run_cli(["/nonexistent/fos-missing-bin-xyz"], timeout=5)[:3], (None, None, b""))
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 5)):
            self.assertEqual(run_cli(["/bin/true"], timeout=5)[:3], (124, None, b""))
            self.assertEqual(divergence_test_log(Path("/bin/true"), Path("/tmp/unused.log"))[0], 124)
            # oracle_readiness.execute_case must classify an executed binary timeout as failed, not did-not-run!
            ev_to: dict[str, object] = {}
            oracle_readiness.execute_case(Path("/bin/true"), "lab11-trace", 4096, {}, ev_to)
            self.assertEqual(ev_to["status"], "failed")
            self.assertEqual(ev_to["first_divergence"], "reporter timed out")
        with mock.patch.object(subprocess, "run", side_effect=FileNotFoundError("no binary")):
            ev_os: dict[str, object] = {}
            oracle_readiness.execute_case(Path("/nonexistent/bin"), "lab11-trace", 4096, {}, ev_os)
            self.assertEqual(ev_os["status"], "did-not-run")


if __name__ == "__main__":
    sys.exit(main())
