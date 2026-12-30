"""GOV.05. Freeze the requirements before running Cargo. Rejudge raw logs offline."""
import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading
import time
import tomllib
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))  # Also load from the export under python -I.
import agt01_evidence as agt01
import frame_evidence as frame
import g0_invariants_evidence as g0_inv
import g0_spec_evidence as g0_spec
import g1_invariants_evidence as g1_inv
import gov01_scaffold as gov01
import gov02_evidence as gov02
import lab04_evidence as lab04
import lab09_evidence as lab09
import mir_evidence as mir
import nuc_diff_evidence as nuc_diff
import test_agt01_e2e as agt01_fixtures
import test_gov02_e2e as gov02_fixtures
import test_gov09_e2e as mir_fixtures
import test_gov09_g1_e2e as mir_g1_fixtures
import test_gov09_g2_e2e as mir_g2_fixtures
import test_lab02_e2e as lab02
import check_lab10 as models
import test_lab10_e2e as lab10
import test_tier0_e2e as tier0

PASS, FAIL, MISSING = "passed", "failed", "did not run"
# rch keeps a job it lost contact with for recovery and exits 1 (fos-xstdl). Such a
# run has no terminal result, so its exit status is not the command's.
RCH_UNCONFIRMED = re.compile(r"(?m)^\[RCH\] remote \S+ completion unconfirmed; ")
# How a request to the build workers ended, in rch's own words (fos-p0qo6). Only `completed` makes the exit status the
# command's. `refused` has started nothing. After the two unconfirmed ends rch keeps the attempt, and nobody knows yet
# what became of it. After `undelivered` the command has succeeded, but its files are not here (fos-f56i8). `stopped` is a
# command that rch ended itself. The gate leaves what it cannot place `unrecognized`, and the exit status then counts as it
# stands.
OFFLOAD_ENDS = ("completed", "refused", "selection_unconfirmed", "completion_unconfirmed", "undelivered", "stopped",
                "unrecognized")
# Why rch ends a command: its time or its disk space on the worker is used up, or somebody cancelled it. It exits as if the
# command had been killed, which the gate took for a failure (fos-gmu0o.11).
OFFLOAD_STOPPED = ("deadline_exceeded", "disk_budget_exceeded", "cancelled")
# The ends without a result that leave an attempt to look up, and what rch exits with.
OFFLOAD_UNCONFIRMED = dict(selection_unconfirmed=1, completion_unconfirmed=1, undelivered=102)
RCH_ATTEMPT = r"rchw-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
RCH_SELECTION = re.compile(rf"selection remains unconfirmed for ({RCH_ATTEMPT}); lease retained for inspection or "
                           "same-identity cancellation; command will not be replayed(?:: |$)")
RCH_RELEASE = re.compile(r"Ownership on \S+ remains uncertain and the command must not be replayed\. "
                         rf"(?:Worker reported \S+\. )?Inspect build \d+ with `rch jobs show ({RCH_ATTEMPT})`(?:: |$)")
RCH_LOST = re.compile(r"(?m)^\[RCH\] remote \S+ completion unconfirmed; ownership retained for recovery "
                      rf"\(no local fallback\)\. .*Inspect build \d+ with `rch jobs show ({RCH_ATTEMPT})`$")
# A request without a worker has printed none of these. A lost job may have, but not that its command failed.
WORKER_SPOKE = re.compile(r"(?m)^\s*(?:Compiling|Checking|Finished|Running|Doc-tests) |^error(?:\[E\d+\])?: "
                          r"|^test (?:result: |.+ \.\.\. )|^\[RCH\] (?:remote \S+ \(|source content receipt: )")
COMMAND_FAILED = re.compile(r"(?m)^error: (?:could not compile|test failed)\b")
# How long the command ran on its worker, without the queue and the transfer.
RCH_RAN = re.compile(r"(?m)^\[RCH\] remote \S+ \((\d+(?:\.\d+)?)s\)")
GOV01_LANE = "GOV.01 workspace lint"
LAB10_LANE = "LAB.10 bounded readiness"
# GOV.09 G2 runs GenMC on this host, so it judges a host fos-mir-gate built from
# exactly these bytes into the fresh export (fos-486xw). ts1 and vmi1152480 both
# cross-build it through RCH's injected zigbuild configuration; hz3 and hz4
# reject it. The G2 build may use either (RCH_WORKER), so one busy worker no
# longer leaves G2 unrun. G2_WORKER remains the single pin LAB.02 uses.
G2_BUILD = "fos-mir-gate-darwin-build"
G2_WORKER = "vmi1152480"
G2_WORKERS = "ts1,vmi1152480"
# What `rch exec --require-remote` exits with when it has started nothing: no worker was free in time, or none
# would take the job. On a shared fleet that says nothing about the lane, so it is asked again.
OFFLOAD_REFUSED = (103, 120)
OFFLOAD_TRIES = 12
# A try that is refused at once is made again after so many seconds.
OFFLOAD_PAUSE = 300
# So long a lane keeps its place in the queue of the workers, unless the caller's RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS says
# something else. By itself rch waits 330 seconds, and whoever asks again starts at the end. In a long queue no lane would
# have its turn that way (fos-gmu0o.11). After this time no new try is made.
OFFLOAD_QUEUE = 4 * 3600
# Lanes that this machine sends out at the same time. The workers are shared, and they run one build of a project at a time
# each, so more lanes would only stand in the queue.
OFFLOAD_AT_ONCE = 12
# How often a lane that `pace` holds back asks again, in seconds.
PACE_PAUSE = 15
# Python suites that this machine runs at the same time. Each has folders of its own, and none starts a guest.
SUITES_AT_ONCE = 4
# A guest suite may take so many times the limit of a lane. It gives each guest a limit of its own and stretches that on
# a crowded host. With the plain limit, suites that had passed there counted as not run (fos-gmu0o.11).
GUESTS_TAKE = 4
G2_TARGET_DIR = "target-g2"
G2_BIN = f"{G2_TARGET_DIR}/aarch64-apple-darwin/debug/fos-mir-gate"
LAB02_BUILD = "fos-lab-host-build"
LAB02_LANE = "LAB.02 fresh seeds"
LAB02_DIR = "target-lab02"
LAB02_BINARIES = ("fos-lab", "spark-replay")
# fos-h47gg.1: the REL.01 lanes boot disks that this run's host fos-image builds around the EFI
# this run verified. A Mac host cross-builds it on a darwin-capable worker, as G2 does.
REL01_BUILD = "fos-image-host-build"
REL01_DIR = "target-rel01"
# fos-en45j: the website boots this kernel in the page, as a program for WASI on a computer of its own. No crate's
# lane compiles that. One lane builds it from the exported tree, and the next runs the site's tests with that build.
WEB_CLIPPY = "web-engine-clippy"
WEB_BUILD = "web-engine-build"
WEB_LANE = "website kernel"
WEB_DIR = "target-web"
WEB_PROGRAMS = ("fos-web", "fos-guest")
# Test file below web/ -> its fewest tests. src/highlight.test.ts did not run here: it reads the plan through the
# site's packages and the plan's date through git, and an export has neither. It runs nothing of the kernel.
WEB_TESTS = {"src/engine.test.ts": 14, "src/guest.test.ts": 14}
WEB_UNRUN = "src/highlight.test.ts"
WEB_RESULT = re.compile(r"(\((?:pass|fail|skip|todo)\) .+?|Ran \d+ tests across \d+ files\.)(?: \[[\d.]+m?s\])?")
# Everybody can read these programs, and a panic message names its source file. It must not name the builder's folders.
WEB_PATHS = re.compile(rb"/(?:Users|Volumes|home|root|private|data/(?:tmp|projects))/")
# Target -> (source, minimum tests, embedding). Empty bin harnesses earn no credit.
TARGETS = {
    "fos-lab": ("lab/fos-lab/src/lib.rs", 1, "Simulated"),
    "controls": ("lab/fos-lab/tests/controls.rs", 16, "Simulated"),
    "cpu": ("lab/fos-lab/tests/cpu.rs", 17, "Simulated"),
    "locking": ("lab/fos-lab/tests/locking.rs", 7, "Simulated"),
    "replay": ("lab/fos-lab/tests/replay.rs", 9, "Simulated"),
    "fos-reference": ("lab/fos-reference/src/lib.rs", 1, "Simulated"),
    "lifetime": ("lab/fos-reference/tests/lifetime.rs", 11, "Simulated"),
    "divergences": ("lab/fos-reference/tests/divergences.rs", 8, "Simulated"),
    "fos-seam": ("lab/fos-seam/src/lib.rs", 3, "Contract"),
    "services": ("lab/fos-seam-hosted/tests/services.rs", 11, "Hosted+Simulated"),
    "Evidence": ("lab/fos-seam/src/lib.rs", 7, "CompileFail"),
    "Hosted": ("lab/fos-seam-hosted/src/lib.rs", 4, "CompileFail"),
    "registry-check": ("tools/registry-check/src/tests.rs", 29, "Static"),
    "gov02_e2e": ("tools/registry-check/tests/gov02_e2e.rs", 1, "Static"),
    "graft": ("tools/registry-check/tests/graft.rs", 4, "Hosted"),
}
LIBRARIES = {name for name, (path, _, kind) in TARGETS.items()
             if "/src/" in path and kind != "CompileFail"}
# Separate-workspace fos-mir-gate test targets (fos-7asei). Every non-live
# target gates landings with explicit case counts; gov09_g2_genmc stays ignored.
MIR_TARGETS = {
    "fos-mir-gate": ("lab/fos-mir-gate/src/lib.rs", 1, "Static"),
    "gov09_unit": ("lab/fos-mir-gate/tests/gov09_unit.rs", 6, "Static"),
    "gov09_g1_unit": ("lab/fos-mir-gate/tests/gov09_g1_unit.rs", 5, "Static"),
    "gov09_g1_e2e": ("lab/fos-mir-gate/tests/gov09_g1_e2e.rs", 1, "Static"),
    "gov09_g2_unit": ("lab/fos-mir-gate/tests/gov09_g2_unit.rs", 9, "Static"),
    mir.LANE: ("lab/fos-mir-gate/tests/gov09_e2e.rs", 1, "Static"),
}
MIR_EMPTY = {
    "lab/fos-mir-gate/src/main.rs": ("bin", "fos-mir-gate"),
}
MIR_IGNORED = {
    "lab/fos-mir-gate/tests/gov09_g2_genmc.rs": (
        "test",
        "gov09_g2_genmc",
        ["genmc_lane_finds_missing_release_and_never_passes_unsupported_or_forged_runs"],
    ),
}
MIR_CASES = {
    "fos-mir-gate": [
        "sha256::tests::nist_sha256_vectors",
        "analysis::audit_tests::forbidden_host_apis_and_nonnull_raw_ptr_ops_are_classified",
        "analysis::audit_tests::tarjan_lock_cycle_detection_finds_long_cycles_and_survives_dense_dags",
        "genmc::audit_tests::emitted_harness_root_qualifies_std_thread_spawn_and_core_primitives",
        "genmc::audit_tests::external_module_decl_catches_raw_strings_raw_ident_cfg_attr_and_include",
        "mir::audit_tests::exact_closure_key_and_fn_item_ty_reject_coercion_and_async_return_spoofing",
    ],
    "gov09_unit": [
        "ffp_detects_hidden_macro_unsafe_and_enforces_ledger_and_receipt_invalidation",
        "hosted_escape_rule_sees_std_calls_whose_mir_paths_would_be_trimmed",
        "xql_separates_generic_hosted_escape_and_irq_allocation_and_classifies_opaque_edges",
        "lock_order_verifier_accepts_disjoint_and_rejects_callback_inversions_and_leaks",
        "compiler_and_dependency_digest_changes_invalidate_receipt_and_yield_points_are_counted",
        "forbid_unsafe_macro_and_non_drop_unwind_leak_and_asm_summary_are_verified",
    ],
    "gov09_g1_unit": [
        "zw9_emits_conservative_conflict_ranges_for_atomics_unsafecell_volatile_and_opaque_ops",
        "w3_compares_exported_traces_against_independent_annotations_and_rejects_ordering_defects",
        "runtime_ordering_and_distinct_compare_exchange_outcomes_cannot_claim_acquire",
        "zw9_unresolved_branch_and_call_aliases_preserve_wildcard_conflicts",
        "w3_perturbed_range_in_multi_defect_trace_identifies_earliest_disagreement",
    ],
    "gov09_g1_e2e": [mir.G1_TEST],
    "gov09_g2_unit": [
        "spec_accepts_bounded_publication_and_refuses_unbounded_unmodelled_or_injected_specs",
        "harness_is_deterministic_and_binds_subject_spec_and_error_label",
        "classifier_requires_complete_matching_genmc_results",
        "kit_refuses_llvm_major_mismatch_and_pin_drift",
        "checked_ir_must_come_from_proof_rustc_and_contain_this_harness",
        "record_digest_changes_with_every_bound_input",
        "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change",
        "cli_refuses_a_stored_record_it_cannot_check",
        "genmc_traces_must_agree_with_the_mir_trace_export",
    ],
    mir.LANE: [mir.TEST],
}
# Other separate-workspace crates whose own suites and clippy gate landings
# (fos-5fah8). Each target source maps to (kind, Cargo name, suite); a None
# suite is a harness that must still run and report zero tests.
ISOLATED = {
    "fos-kernel-crypto": dict(
        root="lab/fos-kernel-crypto",
        targets={
            "src/lib.rs": ("lib", "fos_kernel_crypto", "fos-kernel-crypto"),
            "src/main.rs": ("bin", "fos-kernel-crypto", None),
            "tests/vectors.rs": ("test", "vectors", "vectors"),
            "tests/gov06_e2e.rs": ("test", "gov06_e2e", "gov06_e2e"),
        },
        cases={
            "fos-kernel-crypto": [
                "ed25519::tests::reducing_borrows_through_whole_words",
                "hpke::tests::rfc9180_appendix_a21_internal_key_schedule_matches",
                "csprng::audit_tests::zero_entropy_fails_closed_and_derive_does_not_collide_with_spawn",
            ],
            "vectors": [
                "blake3_official_published_vectors_and_streaming_equivalence",
                "sha512_fips_180_4_published_vectors",
                "ed25519_rfc8032_published_vectors_and_bad_signature_negative_controls",
                "sha256_hmac_hkdf_published_vectors_and_controls",
                "chacha20_poly1305_rfc8439_published_vectors_and_negative_controls",
                "x25519_rfc7748_published_vectors_and_low_order_rejection",
                "hpke_rfc9180_appendix_a21_base_mode_vectors_and_controls",
                "swap_aead_plan_19_6_roundtrip_and_hostile_block_service_controls",
                "crash_seal_plan_31_5_prearmed_single_use_and_rel06_controls",
                "every_primitive_agrees_with_a_second_implementation",
            ],
            "gov06_e2e": ["gov06_e2e_harness_passes_all_cases"],
        },
    ),
    # Frozen from a clean-overlay run of 3ceb11f, unchanged at 921ef39 (fos-gjpjm).
    # None of these libraries has unit tests, so each lib is an empty harness.
    "fos-frm11": dict(
        root="lab/fos-frm11",
        targets={
            "src/lib.rs": ("lib", "fos_frm11", None),
            "src/main.rs": ("bin", "fos-frm11", None),
            "tests/frm11.rs": ("test", "frm11", "frm11"),
            "tests/frm11_e2e.rs": ("test", "frm11_e2e", "frm11_e2e"),
        },
        cases={
            "frm11": [
                "fos_m69_miri_surface_dispositions_and_release_acquire_publication",
                "fos_tdm_bounded_models_pass_clean_and_catch_weakened_guard_plus_pin_checks",
                "fos_g2vf3_simd_kat_and_injected_mismatch_fallback_to_scalar",
            ],
            "frm11_e2e": ["frm11_e2e_harness_passes_controls"],
        },
    ),
    # asupersync at the release that constellation.lock names. fos-lab itself has no external crate.
    "fos-lab-asupersync": dict(
        root="lab/fos-lab-asupersync",
        network=True,
        embedding="Simulated",
        # Its tests print so many rows of each kind, and the report keeps them.
        rows={"lab02-g1": 20, "lab02-g1-control": 11},
        targets={
            "src/lib.rs": ("lib", "fos_lab_asupersync", None),
            "src/main.rs": ("bin", "fos-lab-asupersync", None),
            "tests/lab02.rs": ("test", "lab02", "lab02"),
        },
        cases={
            "lab02": [
                "fos_tdc8x_a_fresh_process_replays_every_order",
                "fos_tdc8x_a_task_that_a_task_starts_runs_too",
                "fos_tdc8x_a_task_that_never_ends_or_panics_is_a_fault",
                "fos_tdc8x_a_timer_an_io_event_and_a_wake_come_in_every_order",
                "fos_tdc8x_a_wake_from_a_foreign_thread_ends_the_run",
                "fos_tdc8x_the_turn_of_a_cancelled_timer_fires_no_other_one",
                "fos_v2lyy_a_foreign_wake_is_refused_in_every_turn",
                "fos_v2lyy_a_foreign_wake_that_changes_nothing_is_refused_too",
                "fos_v2lyy_a_lost_wake_is_a_fault_of_the_run",
                "fos_v2lyy_a_replay_refuses_a_record_of_something_else",
                "fos_v2lyy_a_runtime_that_is_at_work_refuses_everything_else",
                "fos_v2lyy_a_runtime_that_is_not_admitted_does_not_run",
                "fos_v2lyy_a_timer_between_two_ticks_fires_in_the_later_one",
                "fos_v2lyy_a_trace_of_something_else_does_not_pass",
                "fos_v2lyy_every_trace_is_the_one_that_the_rules_give",
                "fos_v2lyy_the_seed_also_decides_which_started_task_runs_first",
                "fos_v2lyy_one_host_thread_runs_at_a_time",
                "cancelled_later_subms_timer_does_not_fire_earlier_live_timer",
                "delayed_reactor_event_delivers_without_task_leak",
            ],
        },
    ),
    "fos-fuzz": dict(
        root="lab/fos-fuzz",
        targets={
            "src/lib.rs": ("lib", "fos_fuzz", None),
            "src/main.rs": ("bin", "fos-fuzz", None),
            "tests/lab09.rs": ("test", "lab09", "lab09"),
            "tests/lab09_e2e.rs": ("test", "lab09_e2e", "lab09_e2e"),
            "tests/frm18_lab.rs": ("test", "frm18_lab", "frm18_lab"),
            "tests/frm04_lab.rs": ("test", "frm04_lab", "frm04_lab"),
            "tests/frm05_smp_lab.rs": ("test", "frm05_smp_lab", "frm05_smp_lab"),
            "tests/nuc03_smp_lab.rs": ("test", "nuc03_smp_lab", "nuc03_smp_lab"),
            "tests/nuc02_smp_lab.rs": ("test", "nuc02_smp_lab", "nuc02_smp_lab"),
            "tests/nuc05_smp_lab.rs": ("test", "nuc05_smp_lab", "nuc05_smp_lab"),
            "tests/threads_lab.rs": ("test", "threads_lab", "threads_lab"),
            "tests/programs_lab.rs": ("test", "programs_lab", "programs_lab"),
            "tests/processes_lab.rs": ("test", "processes_lab", "processes_lab"),
            "tests/nuc21_lab.rs": ("test", "nuc21_lab", "nuc21_lab"),
            "tests/sec03_lab.rs": ("test", "sec03_lab", "sec03_lab"),
        },
        cases={
            "lab09": [
                "boot_info_store_requires_a_permission_fault",
                "kernel_load_rejects_corrupt_segments_before_copy",
                "each_boot_worker_needs_its_own_unmapped_lower_guard",
                "el0_gateway_requires_lower_el_fault_yield_and_checked_exit",
                "nucleus_boot_requires_live_resumes_and_balanced_accounting",
                "final_efi_map_owns_each_bootstrap_frame_once",
                "fos_4rf_valid_4k_and_16k_boot_info_and_valid_handle_ops_pass",
                "fos_4rf_overflowing_extent_and_stale_generation_route_to_distinct_parsers",
                "fos_2ii_padded_defects_minimize_preserving_classification_and_replay_digest",
                "frozen_corpus_covers_both_targets_deterministically",
                "pass1_fresh_eyes_regressions_boot_info_and_handle_ops",
            ],
            "lab09_e2e": ["lab09_e2e_harness_passes_all_cases"],
            "frm18_lab": [
                "fos_xvq_pubcell_histories_linearize_under_lab_schedules",
                "fos_xvq_mpsc_inbox_histories_meet_claim_order_fifo_under_lab_schedules",
                "fos_xvq_epoch_readers_never_observe_a_reclaimed_node_under_lab_schedules",
            ],
            "frm04_lab": [
                "fos_gmu0o_8_exhaustive_small_case_4_frames_2_cpus_symmetry_reduced",
                "fos_gmu0o_8_lab_multicpu_seeded_campaign_with_ram_above_512m",
                "fos_gmu0o_8_all_four_seeded_allocator_faults_are_caught",
                "fos_ay93u_nobody_waits_long_for_a_free_lock_on_a_crowded_host",
                "fos_7pojb_the_heap_takes_and_returns_blocks_while_others_use_it",
                "fos_7pojb_mistakes_around_the_heap_are_noticed",
                "fos_gmu0o_20_a_call_takes_its_own_lock_or_the_common_one_once",
                "fos_gmu0o_20_a_cache_moves_half_its_room_at_a_time",
                "fos_gmu0o_20_nobody_is_refused_while_a_cache_has_a_page",
                "fos_gmu0o_20_a_mask_that_does_not_hold_is_refused",
                "fos_gmu0o_20_processors_share_no_lock_for_their_own_pages",
                "fos_gmu0o_20_lab_the_caches_keep_every_page",
                "fos_gmu0o_20_lab_a_page_comes_back_once",
                "fos_gmu0o_20_lab_mistakes_in_the_caches_are_noticed",
                "fos_gmu0o_20_lab_the_heaps_caches_keep_every_object",
                "fos_gmu0o_20_lab_two_calls_of_the_heap_meet_in_every_gap",
                "fos_gmu0o_20_lab_mistakes_in_the_heaps_caches_are_noticed",
                "fos_hs0yo_2_lab_a_step_of_the_volume_always_gets_its_pages",
                "fos_hs0yo_2_lab_mistakes_around_the_kept_block_are_noticed",
            ],
            "frm05_smp_lab": [
                "fos_gmu0o_3_3_lab_no_caller_of_the_tables_gets_a_used_page_into_the_pool",
                "fos_gmu0o_3_3_lab_any_two_calls_on_the_tables_keep_a_used_page",
                "fos_gmu0o_3_3_lab_a_refused_call_on_the_tables_changes_nothing",
                "fos_gmu0o_3_12_lab_a_page_that_was_code_needs_no_second_question",
                "fos_gmu0o_3_3_lab_judge_of_the_tables_catches_each_planted_mistake",
            ],
            "nuc03_smp_lab": [
                "fos_gmu0o_3_2_lab_seeded_multicpu_campaign_and_offline_topology",
                "fos_gmu0o_3_2_lab_catches_all_three_seeded_smp_scheduler_faults",
                "fos_8jmrg_lab_campaign_judges_order_starvation_and_budgets",
                "fos_8jmrg_lab_groups_keep_their_weighted_share",
                "fos_8jmrg_lab_judge_catches_each_planted_defect",
                "fos_8jmrg_lab_cpus_that_race_lose_nothing",
                "fos_8jmrg_lab_race_catches_each_planted_mistake",
                "fos_dej1_lab_holders_of_locks_do_not_wait_for_weaker_threads",
            ],
            "nuc02_smp_lab": [
                "fos_twuo4_lab_cpus_that_share_regions_agree_with_the_reference",
                "fos_twuo4_lab_the_books_add_up_after_each_call",
                "fos_twuo4_lab_a_call_fits_into_every_gap_of_another",
                "fos_twuo4_lab_short_slices_get_past_what_is_in_use",
                "fos_twuo4_lab_what_can_be_worked_out_by_hand_comes_out_so",
                "fos_24zq_lab_what_never_leaves_is_ended_within_the_bound",
                "fos_nljx8_lab_life_after_life_leaves_nothing_behind",
                "fos_twuo4_lab_regions_side_by_side_share_no_lock",
            ],
            "nuc05_smp_lab": [
                "fos_i2be_lab_cpus_that_share_address_spaces_agree_with_the_reference",
                "fos_i2be_lab_refusals_for_lack_of_memory_change_nothing",
                "fos_i2be_lab_racing_faults_commit_one_page",
                "fos_i2be_lab_any_two_operations_agree_with_the_reference",
                "fos_i2be_lab_separate_root_slots_share_no_lock",
                "fos_i2be_lab_judge_catches_each_planted_mistake",
                "fos_i2be_lab_a_region_full_of_objects_still_pays_for_a_page",
                "fos_paeu2_lab_results_come_in_the_order_of_their_seeds",
                "fos_gmu0o_3_3_lab_spaces_share_the_mappings_of_their_region",
                "fos_gmu0o_3_3_lab_what_a_small_core_refuses_leaves_nothing",
                "fos_gmu0o_3_3_lab_a_large_program_runs_as_a_whole",
                "fos_gmu0o_3_12_lab_an_end_goes_in_small_steps",
                "fos_gmu0o_3_12_lab_any_two_ends_agree_with_the_reference",
                "fos_gmu0o_3_3_lab_a_refused_seal_keeps_the_contents",
                "fos_gmu0o_3_3_lab_a_discard_goes_on_behind_every_border",
                "fos_gmu0o_3_3_lab_parts_of_a_mapping_come_together_again",
                "fos_gmu0o_3_3_lab_a_fork_has_the_contents_of_one_moment",
                "fos_gmu0o_3_12_lab_nothing_changes_in_a_space_that_stands_still",
                "fos_gmu0o_3_3_lab_a_program_is_what_was_loaded_and_nobody_changes_it",
                "fos_ovzy_lab_cpus_that_share_areas_agree_with_the_reference",
                "fos_ovzy_lab_any_two_operations_on_areas_agree_with_the_reference",
                "fos_ovzy_lab_an_area_allows_what_its_rights_say",
            ],
            "threads_lab": [
                "fos_gmu0o_3_2_lab_threads_do_their_work_on_every_cpu",
                "fos_gmu0o_3_2_lab_a_cpu_that_never_starts_gets_no_work",
                "fos_gmu0o_3_2_lab_the_scheduler_hears_where_each_cpu_sits",
                "fos_gmu0o_3_2_lab_threads_catch_each_planted_mistake",
                "fos_gmu0o_3_11_lab_one_cpu_cleans_all_regions_itself",
                "fos_gmu0o_3_11_lab_each_mistake_of_a_cleanup_shows",
            ],
            "programs_lab": [
                "fos_gmu0o_3_3_lab_the_boots_programs_do_their_work_on_every_cpu",
                "fos_gmu0o_3_3_lab_answers_are_those_that_the_guests_are_compared_with",
                "fos_gmu0o_3_3_lab_programs_do_without_a_cpu_that_never_starts",
                "fos_gmu0o_3_3_lab_programs_wait_for_a_cpu_that_stands_still",
                "fos_gmu0o_3_3_lab_programs_catch_each_planted_mistake",
                "fos_gmu0o_3_3_lab_programs_catch_each_mistake_of_the_machine",
            ],
            "processes_lab": [
                "fos_gmu0o_3_3_lab_loaded_programs_have_the_bytes_and_rights_of_their_images",
                "fos_gmu0o_3_3_lab_code_can_fill_a_block",
                "fos_gmu0o_3_3_lab_a_long_line_of_children_is_never_refused",
                "fos_gmu0o_3_3_lab_no_number_of_interrupts_ends_a_program",
                "fos_gmu0o_3_3_lab_there_is_a_loaded_program_in_each_slot",
                "fos_gmu0o_3_3_lab_a_kept_program_goes_before_a_child_is_refused",
                "fos_gmu0o_3_3_lab_loaded_programs_bear_a_short_supply",
                "fos_gmu0o_3_3_lab_loaded_programs_bear_each_failed_allocation",
                "fos_gmu0o_3_3_lab_the_judge_of_loaded_programs_sees_mistakes_of_the_machine",
            ],
            "nuc21_lab": [
                "fos_e6n_radix_lookups_linearize_and_never_see_a_freed_slot_under_lab_schedules",
            ],
            "sec03_lab": [
                "fos_sqciw_nothing_consequential_leaves_without_a_durable_intent",
                "fos_sqciw_without_a_witness_service_only_confined_effects_leave",
                "fos_sqciw_each_planted_defect_is_caught",
            ],
        },
    ),
    "fos-oracle-readiness": dict(
        root="lab/fos-oracle-readiness",
        targets={
            "src/lib.rs": ("lib", "fos_oracle_readiness", "fos-oracle-readiness"),
            "src/main.rs": ("bin", "fos-oracle-readiness", None),
            "tests/lab04_lab11.rs": ("test", "lab04_lab11", "lab04_lab11"),
            "tests/lab04_lab11_e2e.rs": ("test", "lab04_lab11_e2e", "lab04_lab11_e2e"),
        },
        cases={
            "fos-oracle-readiness": [
                "g1::audit_tests::check_cancel_bound_rejects_unfinalized_active_cancellation",
            ],
            "lab04_lab11": [
                "fos_t6oo6_hand_worked_12_unit_trace_passes_at_4k_and_16k_with_tombstone_check",
                "fos_vfw_live_census_and_foreign_reference_survival",
                "fos_1iq_budget_terms_and_double_refund_detection",
                "fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls",
                "fos_ofj_quiescence_and_obligation_linearity_controls",
            ],
            "lab04_lab11_e2e": ["lab11_and_lab04_e2e_harnesses_pass_all_cases"],
        },
    ),
    "fos-simdev": dict(
        root="lab/fos-simdev",
        targets={
            "src/lib.rs": ("lib", "fos_simdev", None),
            "src/main.rs": ("bin", "fos-simdev", None),
            "tests/lab03.rs": ("test", "lab03", "lab03"),
            "tests/lab03_e2e.rs": ("test", "lab03_e2e", "lab03_e2e"),
        },
        cases={
            "lab03": [
                "fos_8x4_simultaneous_timers_delayed_irq_and_entropy_exhaustion",
                "fos_f7f_fault_table_and_saved_fault_plan_boot_replay",
                "pass1_event_driven_ticks_short_deadline_and_post_completion_faults",
            ],
            "lab03_e2e": ["lab03_e2e_harness_passes_all_cases"],
        },
    ),
    "nervec": dict(
        root="tools/nervec",
        targets={
            "src/lib.rs": ("lib", "nervec", "nervec"),
            "src/main.rs": ("bin", "nervec", None),
            "tests/agt01.rs": ("test", "agt01", "agt01"),
            "tests/agt01_e2e.rs": ("test", "agt01_e2e", "agt01_e2e"),
            "tests/agt14.rs": ("test", "agt14", "agt14"),
            "tests/lab14_e2e.rs": ("test", "lab14_e2e", "lab14_e2e"),
        },
        cases={
            "agt01": [
                "fos_gad_parses_d10_lease_and_rejects_missing_effect_class",
                "fos_ixi_generates_eight_artifacts_and_all_three_surfaces_reject_old_wire_type",
                "appendix_d_lossless_json_and_wide_integers",
                "fos_jdt_hosted_sample_agrees_across_ipc_mcp_cli",
                "fos_mqo_evolution_checker_and_independent_binding_validator",
                "pass1_fresh_eyes_regressions_in_json_check_codegen_validator_and_hosted",
                "fos_zckc7_5_each_state_survives_json_and_toon",
                "fos_zckc7_5_the_class_of_a_peer_refusal_is_the_exit_code",
                "fos_1hy83_dry_run_refuses_peer_ok_without_dry_run_confirmation",
                "fos_zckc7_18_separate_nervec_processes_derive_distinct_op_ids",
                "fos_6s70x_workspace_self_test_runs_both_suites",
                "fos_9is0m_1_session_secrets_are_private_shared_and_replaced_once",
                "fos_zckc7_21_a_secret_is_no_word_of_a_command",
                "fos_zckc7_24_the_kit_judges_replies_as_they_are_sent",
                "fos_zckc7_25_the_warnings_of_the_plane_reach_the_caller",
                "fos_zckc7_4_every_command_can_name_a_deadline",
                "fos_zckc7_6_the_plane_is_built_from_these_definitions",
                "nervec_item2_lost_mutation_reply_invalid_flags_and_stdout_failure",
                "nervec_item3_parser_hostile_inputs_linear_bounded_and_fail_closed",
                "fos_59528_nervec_fos_socket_path_limit_exact_and_one_over",
                "nervec_oper_sock_symlink_and_session_override_refused_before_connect",
                "nervec_secret_stdin_survives_session_introduction_retry",
                "nervec_toon_verifier_accepts_error_evidence_and_empty_fix",
                "nervec_wrapper_options_cannot_repair_plane_socket_or_principal",
                "nervec_dynamic_wide_signed_ints_and_typed_lists_match_wire_contract",
                "nervec_plane_session_lock_timeout_when_held",
                "nerv24_r1_server_guard_drops_when_socket_gone_or_replaced_and_streams_block",
                "nerv24_r2_counter_file_preserves_committed_reply_and_skips_no_op_writes",
                "nerv24_r8_real_nerve_bundles_have_unique_names_and_safe_raw_strings",
                "nerv24_r9_secret_default_refused_and_foreign_wrappers_pass_validator",
                "mcp_call_resolves_plane_tools_by_name_and_sends_wire_method",
                "rel08_check_matches_cli_synopsis_with_declared_idempotency_key_param",
                "fos_preserves_unknown_peer_anchor_and_never_invents_a_cut",
                "lease_cli_forwards_peer_warnings_and_counter_file_omits_untracked_fields",
                "foreign_text_wrapper_strictness_field_name_leaks_and_dynamic_reply_check",
                "all_types_agree_across_ipc_mcp_wire_and_cli",
                "real_interfaces_generated_ipc_bindings_compile_with_rustc",
                "nervec_schema_and_wire_match_real_plane_contract_arguments",
                "workspace_compare_with_removed_file_passes_real_hosted_plane",
                "fos_j446s_nervec_keeps_a_session_read_only",
                "fos_j446s_a_registration_that_the_file_cannot_follow_is_no_refusal",
                "fos_j446s_a_lost_answer_to_a_registration_is_an_unknown_outcome",
                "validator_refuses_uncompilable_rust_and_nested_untrusted_compiles_clean",
                "real_plane_previews_match_declared_preview_report_across_methods",
                "real_plane_repeated_calls_checked_against_declared_replay_fields",
                "real_plane_service_restart_effect_details_and_capsule_replies",
                "short_symlink_to_overlong_real_path_refused_with_real_path_and_length",
                "nervec_fos_refuses_loose_or_symlinked_session_store_as_denied",
                "generated_ipc_client_returns_error_for_out_of_range_scalar_int",
                "generated_ipc_client_frames_request_id_optional_args_and_value_validation",
                "witness_payload_parser_matches_plane_strict_json_rules",
                "wide_u64_payload_in_atlas_reply_parses_through_fos_cli",
                "non_idiomatic_casing_compiles_clean_under_deny_warnings",
                "unified_resend_advice_check_judges_by_method_and_ignores_negated_prose",
                "mcp_call_sends_request_id_checks_merged_wire_args_and_refuses_empty_idempotency_key",
                "fos_cli_connects_to_pinned_canonical_socket_and_enforces_umask_proof_private_session_store",
                "early_refusals_of_the_sample_name_the_request",
                "nervec_refuses_cross_dir_hardlink_to_oper_sock_and_overlong_g1_symlink",
                "nervec_session_store_detects_lock_replacement_and_dir_swap",
                "nervec_fos_escapes_control_c1_bidi_and_invisible_chars_in_all_formats",
                "nervec_fos_rejects_wrong_reply_types_mismatched_preview_and_empty_epistemic",
                "nervec_fos_secret_flag_followed_by_cli_options_does_not_false_trigger_secret_in_command",
                "nervec_rejects_unknown_error_class_and_accepts_shipped_interfaces",
                "nervec_accepts_negative_signed_defaults_and_rejects_invalid_ones",
            ],
            "agt01_e2e": ["agt01_e2e_harness_passes_all_23_cases"],
            "agt14": [
                "fos_ipel_replay_preserves_unknown_until_receipt",
                "fos_ipel_missing_intent_cannot_authorize_retry",
            ],
            "lab14_e2e": ["fos_3flik_an_independent_judge_accepts_the_real_binding_and_no_planted_one"],
            "nervec": [
                "plane_session::tests::fos_59528_plane_session_socket_path_limit_exact_and_one_over",
                "plane_session::tests::plane_session_kept_in_refuses_oversized_socket_path",
                "plane_session::tests::plane_session_kept_in_refuses_symlinks_hardlinks_and_empty_principal",
                "plane_session::tests::plane_session_keep_times_out_when_lock_is_held",
                "plane_session::tests::file_name_keeps_short_names_and_handles_exact_and_over_limit",
                "plane_session::tests::file_name_short_spoof_never_collides_with_shortened_long_name",
                "plane_session::tests::plane_session_long_names_differing_in_last_char_stay_separate",
                "plane_session::tests::plane_session_256_capitals_and_long_socket_dir_work_from_intro_to_end",
                "plane_session::tests::fos_j446s_a_session_file_keeps_the_limit",
                "plane_session::tests::plane_session_non_utf8_socket_paths_stay_apart",
                "plane_session::tests::plane_session_keep_recreates_leftover_new_with_0600_and_ignores_symlink",
                "plane_session::tests::plane_session_refuses_foreign_or_writable_dirs_and_files_with_fix",
                "plane_session::tests::plane_session_refuses_symlinks_and_fifos_on_lock_and_file_without_blocking",
                "plane_session::tests::plane_session_treats_uppercase_hex_as_absent_and_keeps_checked_socket_path",
                "plane_session::tests::plane_session_refuses_short_symlink_to_overlong_real_path_with_real_path_and_len",
                "plane_session::tests::plane_session_refuses_group_or_other_readable_modes_and_never_advises_removing_lock",
                "plane_session::tests::plane_session_rechecks_store_between_kept_in_and_after_and_refuses_symlink_or_fifo_sock_dir",
                "plane_session::tests::plane_session_refuses_fifo_lock_with_open_reader_and_ignores_oversized_secret_file",
                "plane_session::tests::plane_session_concurrent_cold_start_with_no_store_converges_with_private_modes",
                "codegen::tests::dir_handle_is_optional_only_for_workspace_param_in_table_and_surfaces",
                "codegen::tests::multi_service_interface_omits_bare_encode_status_ipc_frame",
                "json::tests::wide_unsigned_integers_roundtrip_and_overflow_is_refused",
                "parser::tests::refuses_underscore_reserved_primitives_and_as_str_enum_variant",
            ],
        },
    ),
    "fos-frame-sync": dict(
        root="frame/fos-frame-sync",
        targets={
            "src/lib.rs": ("lib", "fos_frame_sync", "fos-frame-sync"),
            "src/main.rs": ("bin", "fos-frame-sync", None),
            "tests/frm18.rs": ("test", "frm18", "frm18"),
            "tests/frm18_e2e.rs": ("test", "frm18_e2e", "frm18_e2e"),
        },
        cases={
            "fos-frame-sync": [
                "irq_spinlock_tests::irq_spinlock_enforces_locking_spec_hierarchy_and_catches_unmasked_irq",
                "irq_spinlock_tests::irq_spinlock_masks_and_restores_nested_irq_state",
                "irq_spinlock_tests::irq_spinlock_valid_inside_irq_handler_and_preserves_outer_mask",
                "irq_spinlock_tests::fos_ay93u_a_waiter_has_its_turn_by_order_or_by_time",
                "irq_spinlock_tests::fos_ay93u_patience_ends_only_without_progress",
            ],
            "frm18": [
                "fos_3s1_release_acquire_publication_and_mpsc_inbox_conservation",
                "fos_e4g_irq_safe_locks_nested_delivery_and_nmi_controls",
                "fos_tv9_epoch_reclamation_oracle_and_lock_order_refusals",
                "fos_pkf_allocator_failure_injection_cancellation_and_pi_donation",
                "fos_lmq_capacity_backpressure_and_reclaim_budget_failure",
                "fos_d00_lab_lock_graph_edges_hold_on_frame_sync",
                "fos_e4g_delivery_on_each_side_of_mask_acquire_release_restore",
                "fos_tv9_no_reuse_before_the_last_pre_retire_guard_leaves",
                "fos_pkf_deferred_cancel_is_observed_only_after_the_protected_region",
                "fos_8jmrg_an_owning_lock_lends_its_data_to_one_at_a_time",
                "fos_twuo4_a_slot_is_filled_once_and_read_by_all",
                "fos_twuo4_a_set_lends_what_its_locks_protect_until_it_frees_them",
                "fos_twuo4_objects_come_before_regions_and_each_by_ascending_place",
            ],
            "frm18_e2e": ["frm18_e2e_harness_passes_controls"],
        },
    ),
    "fos-nucleus-collections": dict(
        root="nucleus/fos-nucleus-collections",
        targets={
            "src/lib.rs": ("lib", "fos_nucleus_collections", None),
            "src/main.rs": ("bin", "fos-nucleus-collections", None),
            "tests/nuc21.rs": ("test", "nuc21", "nuc21"),
            "tests/nuc21_e2e.rs": ("test", "nuc21_e2e", "nuc21_e2e"),
        },
        cases={
            "nuc21": [
                "fos_c6l_fallible_vec_and_map_match_std_models_and_rollback_on_alloc_failure",
                "fos_c6l_refused_values_return_to_the_caller_and_every_value_drops_once",
                "fos_e6n_radix_tree_concurrent_lookup_reclamation_and_linearizable_model",
                "fos_4sup2_radix_oom_rollback_and_key_bounds_refused",
                "fos_twuo4_slots_hand_out_the_lowest_and_never_move",
                "fos_twuo4_a_chain_keeps_order_and_numbers",
            ],
            "nuc21_e2e": ["nuc21_e2e_harness_passes_controls"],
        },
    ),
    "fos-nucleus-object": dict(
        root="nucleus/fos-nucleus-object",
        targets={
            "src/lib.rs": ("lib", "fos_nucleus_object", "fos-nucleus-object"),
            "src/main.rs": ("bin", "fos-nucleus-object", None),
            "tests/nuc01.rs": ("test", "nuc01", "nuc01"),
            "tests/nuc01_e2e.rs": ("test", "nuc01_e2e", "nuc01_e2e"),
        },
        cases={
            "fos-nucleus-object": [
                "audit_tests::create_object_rejects_orphan_revoker_and_non_region_accept_entry",
            ],
            "nuc01": [
                "fos_vet_s4e_object_kinds_slot_generation_exhaustion_and_restore",
                "fos_07u_umt_lookup_order_attenuation_transfer_and_oom_rollback",
                "fos_58i_heu_selective_and_whole_object_revocation_and_concurrent_race",
                "fos_574_object_rehome_and_handle_rehome_separation",
                "fos_93u_fuzz_handle_calls_finds_no_rights_gain_and_preserves_census",
                "pass1_fresh_eyes_regressions_replace_io_buffer_drain_and_stalled_region_retire",
                "fos_vet_two_holders_trace_transfer_close_and_retirement_and_bare_ids_grant_nothing",
                "fos_s4e_umt_old_keys_refused_sends_and_sent_revocation_chains",
                "fos_58i_574_one_fence_sibling_survives_and_rehomes_are_atomic_and_order_free",
                "fos_heu_publication_and_whole_object_fence_in_both_orders",
                "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
                "fos_gmu0o_19_lost_object_events_are_counted",
                "fos_1zh46_an_object_out_of_reach_costs_its_home_nothing",
                "fos_gmu0o_3_11_a_region_is_cleaned_in_slices",
                "fos_gmu0o_3_11_others_do_not_hold_up_a_cleanup",
                "register_consumer_enforces_kind_and_confinement_flags",
                "restore_table_rejects_zero_refcount_closing_home_and_forged_kind_rights",
                "revoke_whole_object_resumes_draining_and_rejects_revoker_handle",
            ],
            "nuc01_e2e": [
                "nuc01_e2e_harness_passes_controls",
                "fos_27m_scripted_rows_match_independent_expectations",
            ],
        },
    ),
    "fos-nucleus-region": dict(
        root="nucleus/fos-nucleus-region",
        targets={
            "src/lib.rs": ("lib", "fos_nucleus_region", "fos-nucleus-region"),
            "src/main.rs": ("bin", "fos-nucleus-region", None),
            "tests/gft04.rs": ("test", "gft04", "gft04"),
            "tests/gft06.rs": ("test", "gft06", "gft06"),
            "tests/gft17.rs": ("test", "gft17", "gft17"),
            "tests/net05.rs": ("test", "net05", "net05"),
            "tests/net06.rs": ("test", "net06", "net06"),
            "tests/net13.rs": ("test", "net13", "net13"),
            "tests/nuc02.rs": ("test", "nuc02", "nuc02"),
            "tests/nuc02_e2e.rs": ("test", "nuc02_e2e", "nuc02_e2e"),
            "tests/nuc02_units.rs": ("test", "nuc02_units", "nuc02_units"),
            "tests/nuc14.rs": ("test", "nuc14", "nuc14"),
            "tests/nuc15.rs": ("test", "nuc15", "nuc15"),
            "tests/nuc19_transport.rs": ("test", "nuc19_transport", "nuc19_transport"),
            "tests/nuc19_ring_io.rs": ("test", "nuc19_ring_io", "nuc19_ring_io"),
            "tests/nuc24.rs": ("test", "nuc24", "nuc24"),
            "tests/rtm07_route.rs": ("test", "rtm07_route", "rtm07_route"),
            "tests/sta01_mmr.rs": ("test", "sta01_mmr", "sta01_mmr"),
        },
        cases={
            "fos-nucleus-region": [
                "atlas::tests::fos_im684_last_sequence_commits_once_and_never_wraps",
                "atlas::tests::fos_im684_projector_resumes_at_every_cut_and_allocation_refusal",
                "atlas::tests::fos_im684_rebuild_detects_changed_history_and_row_state",
                "atlas::tests::fos_im684_transactor_refusal_precedes_append_and_retry_matches_precondition",
                "atlas::tests::fos_z2sjt_a_hole_inside_the_log_is_never_a_lost_prefix",
                "atlas::tests::fos_z2sjt_a_lost_past_is_refused_and_a_known_one_answered",
                "atlas::tests::fos_z2sjt_nothing_seen_is_not_nothing_kept",
                "graft_sockets::tests::fos_75pq_shutdown_read_preserves_order_across_short_reads",
                "graft_sockets::tests::fos_75pq_streams_take_only_the_int_part_of_how",
                "graft_sockets::tests::fos_75pq_the_write_fails_immediately_while_poll_stays_writable",
                "graft_tier0::calls::tests::fos_9xdjs_2_affinity_is_the_grant",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_a_call_made_again_waits_no_longer",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_each_id_is_its_own",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_the_check_notices_each_wrong_answer",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_the_lab_answers_as_linux_does",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_the_lab_ends_a_program_as_linux_does",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_this_linux_answers_as_recorded",
                "graft_tier0::calls::tests::fos_gmu0o_3_7_this_linux_ends_a_program_as_recorded",
                "graft_tier0::calls::tests::fos_pi7oj_futex_answers_as_linux_does",
                "graft_tier0::calls::tests::fos_pi7oj_the_date_the_coarse_clocks_and_no_groups",
                "graft_tier0::calls::tests::fos_pi7oj_the_limits_of_the_machine_and_of_a_child",
                "graft_tier0::linux_calls::fos_8sgz_sibling_cannot_steal_a_fifo_open_in_progress",
                "graft_tier0::linux_calls::fos_tak1_a_leader_can_exit_first_and_a_requeued_wait_keeps_its_key",
                "graft_tier0::linux_calls::fos_tak1_a_sibling_shares_the_window_and_files_and_leaves_no_zombie",
                "graft_tier0::linux_calls::fos_tak1_thread_pointer_follows_the_thread_and_its_children",
                "graft_tier0::memory_calls::tests::fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_memory",
                "graft_tier0::memory_calls::tests::fos_gmu0o_3_7_the_lab_answers_on_memory_as_linux_does",
                "graft_tier0::memory_calls::tests::fos_gmu0o_3_7_the_lab_refuses_new_code_and_too_much_memory",
                "graft_tier0::memory_calls::tests::fos_gmu0o_3_7_this_linux_answers_on_memory_as_recorded",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_a_lock_that_finds_no_room_changes_nothing",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_a_lock_that_gets_no_memory_changes_nothing",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_each_recorded_answer_can_fail",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_locks_are_as_linux_recorded_them",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_the_check_notices_each_wrong_answer_on_locks",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_the_lab_answers_on_locks_as_linux_does",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_the_lab_stops_a_program_that_waits_for_a_lock",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_the_other_arguments",
                "graft_tier0::lock_calls::tests::fos_gmu0o_3_10_this_linux_answers_on_locks_as_recorded",
                "graft_tier0::name_calls::tests::a_path_is_a_way_and_a_last_name",
                "graft_tier0::name_calls::tests::fos_4l01l_the_check_notices_each_wrong_answer_on_links",
                "graft_tier0::name_calls::tests::fos_4l01l_the_lab_makes_and_follows_links_as_linux_does",
                "graft_tier0::name_calls::tests::fos_4l01l_this_linux_makes_and_follows_links_as_recorded",
                "graft_tier0::name_calls::tests::fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_names",
                "graft_tier0::name_calls::tests::fos_gmu0o_3_7_the_lab_changes_names_as_linux_does",
                "graft_tier0::name_calls::tests::fos_gmu0o_3_7_this_linux_changes_names_as_recorded",
                "graft_tier0::stat_calls::tests::fos_k2d41_both_structures_say_the_same_of_a_device",
                "graft_tier0::stat_calls::tests::fos_k2d41_the_check_notices_each_wrong_answer_on_files",
                "graft_tier0::stat_calls::tests::fos_k2d41_the_lab_tells_what_a_file_is_as_linux_does",
                "graft_tier0::stat_calls::tests::fos_k2d41_this_linux_tells_what_a_file_is_as_recorded",
                "graft_tier0::stat_calls::tests::fos_k2d41_who_may_set_the_times_of_a_file",
                "graft_tier0::wait_calls::tests::fos_0wt7_a_refused_wait_never_spends_an_undelivered_edge",
                "graft_tier0::wait_calls::tests::fos_6ne5g_a_set_is_full_and_a_queue_keeps_its_order",
                "graft_tier0::wait_calls::tests::fos_6ne5g_the_check_notices_each_wrong_answer_on_waits",
                "graft_tier0::wait_calls::tests::fos_6ne5g_the_lab_stops_a_program_that_waits_for_a_file",
                "graft_tier0::wait_calls::tests::fos_6ne5g_the_lab_waits_for_files_as_linux_does",
                "graft_tier0::wait_calls::tests::fos_6ne5g_this_linux_waits_for_files_as_recorded",
                "graft_tier0::signal_calls::tests::fos_guanf_a_child_and_a_new_program_start_with_their_own_signals",
                "graft_tier0::signal_calls::tests::fos_guanf_a_due_signal_acts_before_the_call",
                "graft_tier0::signal_calls::tests::fos_guanf_a_frame_says_where_the_floating_point_registers_are",
                "graft_tier0::signal_calls::tests::fos_guanf_a_message_can_ask_for_no_signal",
                "graft_tier0::signal_calls::tests::fos_guanf_a_parent_is_told_as_its_action_says",
                "graft_tier0::signal_calls::tests::fos_guanf_a_wait_gives_its_mask_back",
                "graft_tier0::signal_calls::tests::fos_guanf_handlers_run_on_top_of_each_other",
                "graft_tier0::signal_calls::tests::fos_guanf_kill_reaches_all_it_names_or_none",
                "graft_tier0::signal_calls::tests::fos_guanf_signals_act_in_their_order",
                "graft_tier0::signal_calls::tests::fos_guanf_the_check_notices_each_wrong_answer_on_signals",
                "graft_tier0::signal_calls::tests::fos_guanf_the_lab_answers_on_signals_as_linux_does",
                "graft_tier0::signal_calls::tests::fos_guanf_the_lab_stops_a_program_that_waits_for_a_signal",
                "graft_tier0::signal_calls::tests::fos_guanf_the_room_for_signals_is_made_before",
                "graft_tier0::signal_calls::tests::fos_guanf_the_stack_in_use_stays",
                "graft_tier0::signal_calls::tests::fos_guanf_this_linux_answers_on_signals_as_recorded",
                "graft_tier0::signal_calls::tests::fos_guanf_timers_ring_by_their_own_clocks",
                "graft_tier0::signal_calls::tests::fos_m9w0_a_frame_gives_back_what_it_took",
                "graft_tier0::signal_calls::tests::fos_m9w0_actions_follow_their_process",
                "graft_tier0::signal_calls::tests::fos_m9w0_signals_wait_once",
                "graft_tier0::signal_calls::tests::fos_uspjr_a_handler_needs_room_and_a_way_back",
                "graft_tier0::process_calls::tests::fos_v32sw_a_caller_waits_until_the_child_it_asked_for_ends",
                "graft_tier0::process_calls::tests::fos_1sq19_a_fault_writing_usage_leaves_status_and_consumes_the_child",
                "graft_tier0::process_calls::tests::fos_1sq19_getrusage_and_times_read_the_same_two_accounts",
                "graft_tier0::process_calls::tests::fos_1sq19_only_waited_time_follows_a_child_through_exec_and_exit",
                "graft_tier0::process_calls::tests::fos_1sq19_the_lab_charges_instructions_and_calls_but_no_wait",
                "graft_tier0::process_calls::tests::fos_v32sw_a_group_is_waited_for_by_its_number",
                "graft_tier0::process_calls::tests::fos_v32sw_the_check_notices_each_wrong_answer",
                "graft_tier0::process_calls::tests::fos_v32sw_the_lab_waits_for_a_child_as_linux_does",
                "graft_tier0::process_calls::tests::fos_v32sw_this_linux_waits_for_a_child_as_recorded",
                "graft_tier0::console::tests::fos_pi9y_the_line_follows_the_open_file_through_dup_fork_and_reuse",
                "graft_tier0::console::tests::fos_pi9y_changing_one_field_preserves_the_rest_of_the_record",
                "graft_tier0::console::tests::fos_pi9y_writes_only_the_terminal_record_to_user_pages",
                "graft_tier0::console::tests::fos_pi9y_reading_a_console_never_admits_a_linux_process_to_the_gateway",
                "graft_tier0::datagram_calls::tests::fos_no9pa_a_failure_loses_no_datagram",
                "graft_tier0::datagram_calls::tests::fos_no9pa_datagram_calls_answer_as_linux_does",
                "graft_tier0::datagram_calls::tests::fos_no9pa_what_is_not_carried_out_is_written_down",
                "graft_tier0::socket_pairs::tests::fos_6ne5g_a_full_pair_takes_more_only_after_its_peer_closed",
                "graft_tier0::socket_pairs::tests::fos_uuabw_both_kinds_of_stream_answer_the_linux_calls_in_order",
                "graft_tier0::socket_pairs::tests::fos_uuabw_each_fault_changes_a_recorded_call",
                "graft_tier0::stream_calls::local::tests::fos_8sgz_an_altered_result_or_byte_cannot_pass_the_program",
                "graft_tier0::stream_calls::local::tests::name_is_the_given_byte_string_until_the_first_zero",
                "graft_tier0::stream_calls::local::tests::a_woken_caller_no_longer_waits_on_the_file_slot",
                "graft_tier0::stream_calls::local::tests::failed_reservation_publishes_nothing_and_zero_backlog_takes_one",
                "graft_tier0::stream_calls::local::tests::reusing_an_inode_cannot_redirect_a_new_caller_or_lose_a_pending_one",
                "graft_tier0::stream_calls::local::tests::shutdown_before_a_connection_has_no_peer_to_signal",
                "graft_tier0::stream_calls::local::tests::last_close_distinguishes_no_accept_from_a_fault_returning_the_name",
                "graft_tier0::stream_calls::messages::tests::fos_kd6q3_a_failed_copy_cannot_consume_a_reset",
                "graft_tier0::stream_calls::messages::tests::fos_kd6q3_a_peek_cannot_wait_past_its_own_window",
                "graft_tier0::stream_calls::messages::tests::fos_kd6q3_no_flag_can_be_dropped_silently",
                "graft_tier0::stream_calls::messages::tests::fos_kd6q3_stream_flags_match_linux_or_identify_the_gap",
                "graft_tier0::stream_calls::tests::fos_zqnn7_a_call_that_waited_begins_no_connection",
                "graft_tier0::stream_calls::tests::fos_zqnn7_connections_answer_as_linux_does",
                "graft_tier0::file_calls::tests::fos_6nzp_a_refused_pipe_or_fork_publishes_nothing",
                "graft_tier0::file_calls::tests::fos_6nzp_a_stale_generation_and_wrong_counts_are_detected",
                "graft_tier0::file_calls::tests::fos_6nzp_last_close_returns_the_room_for_the_next_pipe",
                "graft_tier0::file_calls::tests::fos_6nzp_reserve_both_numbers_and_charge_the_receiver",
                "graft_tier0::file_calls::tests::fos_8sgz_short_pipe_writes_and_the_edge_for_room",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_a_flag_that_nothing_honours_is_a_gap",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_files",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_the_lab_answers_on_files_as_linux_does",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_the_lab_opens_paths_as_linux_does",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_answers_on_files_as_recorded",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_answers_on_files_in_memory_as_recorded",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_answers_on_other_files_as_recorded",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_decides_each_open_the_same",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_opens_paths_as_recorded",
                "graft_tier0::file_calls::tests::fos_gmu0o_3_7_this_linux_runs_programs_of_one_name_side_by_side",
                "graft_tier0::file_calls::tests::fos_pi7oj_openat2_refuses_what_it_does_not_know",
                "shared::tests::fos_nljx8_a_place_without_generations_left_is_not_used_again",
                "mail_leases::tests::a_pin_at_epoch_zero_retains_later_keys_and_cannot_be_evicted_for_a_new_session",
                "mail_leases::tests::a_receipt_cannot_move_between_inboxes_with_the_same_sequence_and_digest",
                "mail_leases::tests::access_is_rechecked_before_reading_a_pending_receipt_or_advancing_a_cursor",
                "mail_leases::tests::delivery_identity_outlives_compaction_and_detects_a_duplicate_in_another_slot",
                "mail_leases::tests::funding_failures_leave_no_delivery_admission_probe_or_session",
                "mail_leases::tests::repair_and_unknown_outcomes_pin_only_their_own_session",
                "mail_leases::tests::retired_prefix_survives_restart_and_does_not_consume_a_live_slot",
                "net_proto::receive_tests::fos_6ne5g_an_inbox_is_not_a_readable_edge",
                "net_proto::receive_tests::fos_6ne5g_only_delivery_or_refusal_advances_the_socket",
                "net_proto::receive_tests::fos_82bch_a_busy_card_and_eight_processes_have_the_same_deadlines",
                "net_proto::receive_tests::fos_82bch_a_listener_looks_once_and_times_its_first_answer_from_dispatch",
                "net_proto::receive_tests::fos_82bch_a_lost_end_retries_once_and_an_ack_on_the_deadline_wins",
                "net_proto::receive_tests::fos_82bch_a_retry_does_not_swallow_the_next_ack",
                "net_proto::receive_tests::fos_82bch_only_an_unanswered_write_or_window_probe_exhausts_patience",
                "net_proto::receive_tests::fos_82bch_an_empty_wait_leaves_a_late_frame_on_the_card",
                "net_proto::receive_tests::fos_p3cu_a_partial_send_resumes_at_the_same_byte_after_a_window_probe",
                "net_proto::receive_tests::fos_p3cu_a_queued_byte_probes_closed_credit_without_duplicate_delivery",
                "net_proto::receive_tests::fos_p3cu_an_ack_counts_only_in_a_segment_that_the_window_holds",
                "net_proto::receive_tests::fos_p3cu_an_oversized_segment_cannot_retire_a_write_or_enter_the_queue",
                "net_proto::receive_tests::fos_p3cu_filling_the_gap_keeps_the_fin_even_when_its_bytes_are_duplicates",
                "net_proto::receive_tests::fos_p3cu_the_final_drain_reports_a_refused_receive_allocation",
                "net_proto::receive_tests::fos_p3cu_the_final_ack_releases_the_upload_queue",
                "net_proto::receive_tests::fos_rhdgw_window_updates_do_not_request_a_second_copy",
                "net_proto::receive_tests::fos_rhdgw_two_replies_arrive_in_the_other_turn",
                "net_proto::receive_tests::fos_rhdgw_a_waiting_connection_keeps_a_caller_and_a_datagram",
                "net_proto::receive_tests::fos_rhdgw_a_full_socket_cannot_displace_another_or_survive_close",
                "net_proto::receive_tests::fos_rhdgw_closed_and_listening_ports_answer_only_valid_requests",
                "vfs::tests::fos_gmu0o_3_7_a_file_without_a_name_is_gone_with_its_last_handle",
                "cx::batch4_audit_tests::cx_policy_epoch_monotonic_and_delegation_rejects_retired_server_parent",
                "cx::batch4_audit_tests::drv_framework_quarantine_topology_change_recovers_independent_domain_peers",
                "cx::batch4_audit_tests::hybrid_rtm_fences_vfork_cancel_and_abort_resumes_parent",
                "cx::batch4_audit_tests::net_config_cgnat_blocked_and_unpin_revoked_wildcard_evicts",
                "cx::batch4_audit_tests::netd_restart_retires_snat_and_undelivered_rx_and_labels_rejects_sink_zero",
                "cx::batch4_audit_tests::seccomp_equal_action_prefers_newer_filter_and_prevents_errno_zero_bypass",
                "egress_broker::audit_tests::unbound_backend_ip_rfc1918_and_zero_cost_requests_fail_closed",
                "elf_loader::audit_tests::tls_variant_i_high_align_and_zero_page_size_and_stack_overlap_guarded",
                "graft_tier0::calls::tests::audit_sleep_wakeup_skips_re_reading_timespec_and_sibling_tid_queries_work",
                "graft_tier0::signal_calls::tests::audit_frame_enter_resets_fp_state_on_both_isas",
                "graft_tier0::signal_calls::tests::tkill_and_tgkill_sigkill_to_sibling_reaches_thread_group_owner",
                "graft_tier0::socket_pairs::tests::audit_unix_not_accepted_reports_pollout_even_when_buffer_full",
                "graft_tier0::wait_calls::tests::audit_sets_can_hold_rejects_self_loop_and_queue_handles_dense_5_level_dag",
                "label_flow::batch5_audit_tests::egress_broker_rejects_crlf_and_whitespace_request_smuggling",
                "label_flow::batch5_audit_tests::evidence_waiters_admit_on_drain_and_prune_cancelled",
                "label_flow::batch5_audit_tests::label_flow_rejects_duplicate_output_and_allows_private_to_private_sink",
                "label_flow::batch5_audit_tests::mcp_gateway_rejects_zero_or_duplicate_method_id_and_checks_session_first",
                "label_flow::batch5_audit_tests::proc_sys_dev_fd_reuse_does_not_hijack_existing_magic_link_handle",
                "label_flow::batch5_audit_tests::tcp_stream_in_window_rst_sends_challenge_ack_without_resetting",
                "mail_leases::tests::revoked_principal_cannot_acquire_or_use_prior_lease",
                "socket_obj::audit_tests::public_create_socket_rejects_arbitrary_stream_loopback_peer_injection",
                "vfs::tests::zero_byte_write_past_eof_lock_rights_and_set_mode_lease_invalidation",
                "virtqueue_guard::audit_tests::gpu2d_ring_aliasing_high_msix_overflow_and_reset_detach_fail_closed",
                "witness::audit_tests::mmr_append_leaf_is_atomic_on_oom_during_merge",
            ],
            "rtm07_route": [
                "a_request_reaches_only_the_instance_that_is_ready",
                "a_stop_tells_each_client_what_was_done_and_the_next_run_starts_clean",
                "readiness_of_a_run_the_route_never_saw_opens_nothing",
                "a_delayed_close_cannot_retire_the_current_run",
                "matching_generation_alone_cannot_close_or_replace_a_run",
                "neither_an_old_start_nor_an_old_child_can_return_after_two_stops",
                "first_breath_runs_the_supervised_route_across_all_simulated_profiles",
                "every_client_is_told_the_truth_under_crashes_pauses_and_restarts",
                "the_campaign_notices_each_defect",
            ],
            "gft04": [
                "fos_tzap_signal_mask_order_and_writable_ucontext_sigreturn",
                "fos_jsup_fos_1onx_job_control_foreground_switch_and_pty_hangup",
                "fos_h73n_sa_restart_vs_eintr_never_duplicates_partial_io_progress",
                "fos_gmu0o_7_a_caught_signal_runs_the_handler_next_and_sigkill_is_recorded",
            ],
            "gft06": [
                "fos_8on5_pid_recycling_rejects_old_synthetic_node_reference",
                "fos_0vjs_exec_invalidates_pre_exec_mem_handle_while_fresh_view_reflects_replacement",
                "fos_3w5y_fos_u9oa_cross_zone_isolation_and_object_identity_magic_links",
            ],
            "gft17": [
                "fos_6byw_fos_099m_cbpf_limits_stacking_and_pre_decode_unknown_syscall",
                "fos_0yil_tsync_incompatible_sibling_atomic_rollback_and_sigsys_metadata",
                "fos_jqt8_fos_w6yn_landlock_intersection_and_zero_native_gateway_dispatches",
            ],
            "net05": [
                "fos_halm_backward_wall_slew_preserves_monotonic_timers_and_route_lpm",
                "fos_rl4w_broker_only_synthetic_dns_zero_upstream_disclosure_and_metadata_rebind_refusal",
                "fos_m469_10000_wildcard_exhaustion_preserves_exact_names_and_never_recycles_stale_ips",
                "fos_8svc_in_ttl_revocation_fences_pooled_conn_and_shared_ip_requires_sni_mediation",
                "fos_gmu0o_7_routes_timers_names_and_icmp_errors_hold_at_their_edges",
            ],
            "net06": [
                "fos_bhb2_substituted_zone_generation_rejected_without_contacting_endpoint",
                "fos_ldab_mismatched_sni_and_http_authority_refused_before_credential_injection",
                "fos_t0n0_changed_body_under_same_operation_key_fails_without_second_spend",
                "fos_9hul_fos_9vb1_unapproved_upgrade_and_warden_crash_recovery_fail_closed",
            ],
            "net13": [
                "fos_jgdi_interrupted_stream_retains_reservation_refuses_unfunded_continuation_and_server_state",
                "fos_m5jx_wire_profile_validation_and_cross_scope_cache_hint_isolation",
            ],
            "nuc02": [
                "fos_9tcu_names_and_openings_keep_one_charge",
                "fos_9tcu_refused_growth_and_publication_are_atomic",
                "fos_gmu0o_3_7_a_file_without_a_name_goes_with_its_last_opening",
                "fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback",
                "fos_we21_r8g6_guests_obligations_and_injected_leaks",
                "fos_8s40_5f7m_cooperative_close_cancellation_and_resurrection_refusal",
                "fos_vn5h_two_granule_hand_worked_12_unit_cost_trace",
                "fos_75pq_tcp_stream_survives_loss_windows_and_calls",
                "fos_gmu0o_19_lost_call_traces_are_counted",
                "fos_gmu0o_19_a_send_permit_keeps_its_place_and_its_memory",
                "fos_zqnn7_a_call_goes_on_where_its_last_turn_ended",
                "fos_zqnn7_no_peer_keeps_a_call_for_ever",
                "fos_zqnn7_two_streams_find_each_other_through_a_listener",
                "nuc08_fos_9qmnm_1_bad_entry_mid_batch_and_link_chains_never_wedge",
                "nuc08_fos_9qmnm_1_pilot_defects_stale_op_gen_and_buf_gen_advance",
                "nuc08_fos_9qmnm_1_seeded_property_external_cqe_recorder_exactly_once",
                "nuc08_fos_9qmnm_1_ten_million_ops_constant_memory_and_oom_completion",
                "an_allowed_sink_leaves_an_audit_record",
                "a_path_follows_the_allowed_number_of_links_and_no_more",
                "a_path_goes_up_from_where_it_starts_and_never_out_of_its_root",
                "a_directory_has_the_path_that_leads_to_it_now",
                "fos_k2d41_each_change_moves_the_times_it_should",
                "a_pinned_page_is_fenced_when_its_file_is_truncated",
                "two_leases_never_share_a_number",
                "a_finished_transfer_releases_its_own_bytes",
                "a_long_input_has_its_published_digest",
                "a_parked_poller_asks_to_be_called",
                "a_standing_grant_pays_for_each_effect",
                "fos_sqciw_an_effect_waits_for_an_intent_that_survives_a_restart",
                "a_full_log_refuses_an_ordinary_record",
                "a_session_that_takes_over_shares_no_number",
                "a_device_is_quiet_after_its_bus_changed",
                "a_process_that_starts_a_linux_program_obeys_its_filter",
                "memory_behind_a_display_resource_stays",
                "a_chain_of_callers_ends_at_its_limit",
                "fos_gmu0o_7_each_frame_of_a_stream_has_its_own_ip_identification",
                "fos_gmu0o_7_a_memfs_pipe_keeps_byte_order_across_its_wrap_and_a_closed_region_takes_nothing",
                "fos_gmu0o_7_a_region_settles_what_it_sends_and_once_closed_receives_nothing",
                "fos_gmu0o_7_each_netd_listener_has_its_own_number",
                "fos_gmu0o_7_a_replay_shows_a_prompt_to_a_caller_cleared_for_its_label",
                "fos_gmu0o_7_recv_on_an_empty_open_stream_says_eagain_until_the_peer_ends_it",
                "fos_gmu0o_7_pressure_takes_the_oldest_pages_first_after_frames_are_reused",
                "fos_gmu0o_7_a_tcp_l2_request_pays_for_its_buffers_before_the_first_frame",
                "fos_gmu0o_7_a_name_that_exists_is_no_longer_a_cached_miss",
                "fos_gmu0o_7_a_truncation_is_durable_only_after_its_own_write_back",
                "fos_gmu0o_7_a_region_settles_only_at_home_and_a_closing_one_enters_no_guest",
            ],
            "nuc02_e2e": [
                "nuc02_e2e_harness_passes_controls",
                "fos_wcev_scripted_rows_match_independent_expectations",
            ],
            "nuc02_units": [
                "fos_7t7q_close_reserve_precedes_publication_and_children_count_until_closed",
                "fos_u2qg_terms_stay_separate_and_each_ticket_settles_once",
                "fos_5f7m_leaks_are_reported_and_a_closed_region_stays_closed",
                "fos_we21_closing_refuses_new_guests_and_keeps_each_way_out",
                "fos_r8g6_first_settlement_wins_and_an_exit_leak_names_its_custodian",
                "fos_gmu0o_9_eleven_cancel_kinds_severity_lattice_grace_and_evidence",
                "fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases",
                "fos_gmu0o_19_oom_audit_and_evidence_gap_accounting",
                "fos_gmu0o_19_a_full_heap_keeps_no_region_open",
                "fos_gmu0o_19_a_failed_launch_leaves_nothing_behind",
                "fos_gmu0o_19_a_full_heap_keeps_no_zone_open",
                "fos_gmu0o_19_a_full_heap_stops_every_service",
                "fos_1zh46_a_small_region_makes_objects_for_ever",
                "fos_1zh46_two_regions_settle_an_object_once_in_any_order",
                "fos_7jp8h_a_closed_channel_gives_its_record_back",
                "fos_gmu0o_3_11_slices_and_one_close_end_alike",
                "fos_b62dp_template_allow_egress_enforcement_all_seven_templates",
                "fos_gmu0o_7_handles_and_reply_duties_move_to_one_holder",
                "fos_gmu0o_7_revoked_leases_and_reused_principals_leave_no_authority",
                "fos_gmu0o_7_component_faults_leave_no_thread_in_core",
                "fos_gmu0o_7_withdrawn_grants_and_late_templates_start_no_process",
                "fos_gmu0o_7_same_size_keeps_leases_and_mappings_and_a_cut_frees_pages",
                "fos_gmu0o_7_stopped_queues_address_limit_and_read_only_zone",
                "fos_gmu0o_7_audit_log_limits_hold_at_their_edges",
                "fos_gmu0o_7_a_driver_starts_over_after_a_reset",
                "fos_gmu0o_7_a_private_read_and_a_release_leave_their_marks",
                "fos_gmu0o_7_the_label_history_is_what_happened",
                "fos_gmu0o_7_views_files_and_escrows_end_where_they_end",
                "fos_gmu0o_7_init_replans_after_a_new_manifest_counts_instances_and_drains_once",
            ],
            "nuc14": [
                "fos_r79h_private_read_in_shared_child_retains_raised_floor_after_child_exit",
                "fos_o8z8_private_read_raced_against_queued_public_output_forbids_private_egress",
            ],
            "nuc15": [
                "fos_ijbq_foreign_mapping_charges_home_once_and_preserves_sealed_cache_floor",
                "fos_wvnr_fixed_fallback_reclaims_clean_pages_deterministically_with_adaptation_disabled",
                "fos_qur2_fos_dz8i_reserved_writeback_under_zero_credits_and_cross_isa_sampling",
                "fos_gmu0o_7_reclaim_decisions_have_their_own_steps_and_writeback_returns_its_slots",
            ],
            "nuc19_transport": [
                "nuc19_transport_parses_qemu_layout_and_refuses_hostile_capabilities",
                "nuc19_transport_start_follows_virtio_order",
                "nuc19_transport_hostile_device_ends_failed",
                "nuc19_transport_config_snapshot_is_consistent",
                "nuc19_transport_delegation_respects_both_granules",
                "nuc19_transport_feeds_the_guard",
                "nuc19_transport_doorbell_beside_msix_is_never_delegated",
            ],
            "nuc19_ring_io": [
                "nuc19_ring_io_entropy_round_trip_wraps_the_ring",
                "nuc19_ring_io_publishes_exactly_the_guard_chain",
                "nuc19_ring_io_hostile_device_quarantines_and_frees_nothing",
                "nuc19_ring_io_refusals_write_nothing",
                "nuc19_entropy_probe_end_to_end",
                "nuc19_entropy_probe_fails_closed",
                "nuc19_block_probe_reads_a_sector",
                "nuc19_block_probe_fails_closed",
                "nuc19_block_probe_rereads_a_bootfs_page",
                "nuc19_block_probe_reads_a_whole_session",
                "nuc19_block_probe_multi_sector_fails_closed",
                "nuc19_a_disk_that_stands_still_is_waited_for_by_time",
                "nuc19_block_probe_writes_durably",
                "nuc19_block_probe_write_fails_closed",
                "nuc19_blockd_volume_io_reaches_the_virtio_disk",
                "nuc19_blockd_writes_a_run_as_one_request",
                "nuc19_blockd_sim_disk_round_trips",
                "nuc19_read_only_virtio_disk_denies_writes_before_any_request",
                "nuc19_blockd_backend_refusals_fail_closed",
                "nuc19_blockd_reads_the_gpt_through_the_virtio_disk",
                "nuc19_console_probe_writes_port0",
                "nuc19_net_probe_exchanges_a_frame",
                "nuc19_net_probe_takes_a_count_the_device_left_alone",
                "nuc19_net_probe_fails_closed",
                "nuc19_net_probe_resolves_the_gateway_through_net01",
                "nuc19_net_link_keeps_frames_that_come_between_two_calls",
                "nuc19_net_link_fails_closed",
                "net01_datagrams_reach_only_their_socket",
                "nuc19_guard_takes_net_multiqueue_only_with_its_control_queue",
                "nuc19_guard_refuses_invalid_mq_commands",
                "nuc19_block_read_completes_by_the_queue_interrupt",
            ],
            "nuc24": [
                "fos_oc23_foreground_change_between_auth_and_enqueue_admits_zero_stale_bytes",
                "fos_khqf_buffered_mode_change_before_guardian_replacement_withholds_until_watermark",
                "fos_po8f_fos_nykv_interrupted_paste_prefix_retirement_and_keeper_rebind_race",
                "fos_swtr_custom_vintr_requires_signal_authority_and_echo_headroom_prevents_partial_admission",
                "fos_gmu0o_7_pty_echo_default_takeover_replay_sequence_and_retirement_hold",
            ],
            "sta01_mmr": [
                "fos_gmu0o_5_mmr_matches_full_tree_oracle_at_powers_of_two_skewed_and_every_cut",
                "fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root",
                "fos_gmu0o_5_post_truncation_retained_record_verifies_against_old_signed_head",
                "fos_gmu0o_5_witness_store_frontier_ordering_recovery_recompute_and_legacy_no_root",
                "fos_im684_witness_reads_wait_for_publication",
                "fos_im684_witness_reads_verify_hidden_records_and_the_warm_head",
                "fos_im684_an_upgraded_stream_cannot_discard_its_sync_proof",
                "fos_im684_a_broken_prefix_cannot_advance_or_be_reclaimed",
                "fos_im684_a_flushed_receipt_cannot_settle_a_checkpointed_intent",
                "fos_im684_checkpoint_overflow_never_returns_a_partial_intent_list",
                "fos_im684_sync_survives_successive_torn_slot_repairs",
                "fos_gmu0o_5_multi_group_crash_cuts_torn_slot_repair_and_ring_overflow_gap",
                "fos_gmu0o_5_python_sta01_e2e_harness_passes",
            ],
        },
    ),
    "fos-nucleus-sched": dict(
        root="nucleus/fos-nucleus-sched",
        targets={
            "src/lib.rs": ("lib", "fos_nucleus_sched", "fos-nucleus-sched"),
            "tests/finalizers.rs": ("test", "finalizers", "finalizers"),
            "tests/nuc03.rs": ("test", "nuc03", "nuc03"),
        },
        cases={
            "fos-nucleus-sched": [
                "timer::tests::fos_p3cu_near_and_overflow_need_no_wheel_buckets",
                "timer::tests::fos_p3cu_timer_words_cover_every_slot_across_wrap",
                "timer::tests::fos_p3cu_fund_each_timer_word_before_publishing",
            ],
            "finalizers": [
                "fos_lwt2_storms_end_in_time_below_the_ceiling",
                "fos_lwt2_storms_catch_each_planted_mistake",
                "fos_lwt2_only_the_group_that_asks_for_too_much_is_refused",
                "fos_lwt2_work_done_early_still_costs_the_part_of_its_group",
                "fos_lwt2_the_order_and_the_rests_of_one_lane",
                "fos_gmu0o_3_11_closed_regions_are_cleaned_in_the_lane",
                "fos_gmu0o_3_11_each_planted_mistake_is_found",
                "fos_gmu0o_3_11_the_loop_cleans_in_the_idle_threads",
            ],
            "nuc03": [
                "two_thread_timer_driven_preemption_and_tickless_deadlines",
                "fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle",
                "fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order",
                "fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads",
                "fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit",
                "fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff",
                "fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort",
                "fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt",
                "work_stealing_respects_topology_cancel_first_and_unstealable_flags",
                "fallible_allocation_failure_and_double_runqueue_lock_order_refusals",
                "fos_gmu0o_3_2_smp_scheduler_topology_migration_steal_linearizability_and_faults",
                "fos_8jmrg_cpus_that_run_at_once_lose_no_thread_wake_or_register",
                "fos_8jmrg_the_next_cpu_reads_the_registers_that_the_last_one_saved",
                "fos_8jmrg_of_two_cpus_that_cross_the_second_sees_the_first",
                "fos_8jmrg_a_cpu_that_does_not_use_its_slot_passes_it_on",
                "fos_8jmrg_two_cpus_that_want_the_last_slot_get_it_once",
                "fos_62ijz_no_idle_cpu_beside_a_thread_that_it_may_take",
                "fos_t1lof_a_full_group_keeps_nobody_awake",
                "fos_8jmrg_a_thread_that_goes_hides_no_other",
                "fos_8jmrg_a_cpu_leaves_a_blocked_thread_without_any_memory",
                "fos_gmu0o_3_11_an_idle_cpu_and_a_free_thread_find_each_other",
            ],
        },
    ),
    "fos-nucleus-vm": dict(
        root="nucleus/fos-nucleus-vm",
        targets={
            "src/lib.rs": ("lib", "fos_nucleus_vm", None),
            "tests/nuc05.rs": ("test", "nuc05", "nuc05"),
        },
        cases={
            "nuc05": [
                "nuc05_tree_attenuation_and_destroy",
                "nuc05_map_checks_refuse_without_state_change",
                "nuc05_wx_rules_and_per_page_census",
                "nuc05_region_close_removes_exactly_its_mappings",
                "nuc05_limits_budget_and_allocation_failure",
                "nuc05_sequential_reference_differential",
                "nuc05_fault_commits_on_first_touch_and_invalidates_on_change",
                "nuc05_sparse_companions_split_only_on_fault",
                "nuc05_pinned_backing_models_the_boot_user_image",
                "nuc05_a_refused_allocation_leaves_no_trace",
                "nuc05_a_refused_request_changes_nothing",
                "nuc05_clones_pins_and_copies_are_paid_for_first",
                "nuc05_a_refused_clone_changes_nothing_at_all",
                "nuc05_a_clone_has_the_same_areas_and_a_move_changes_its_area",
                "nuc05_each_operation_takes_exactly_its_locks",
                "nuc05_the_lock_record_says_when_it_is_full",
                "nuc05_generations_never_repeat_and_a_parked_cpu_proves_nothing",
                "nuc05_a_reverse_walk_takes_translations_away",
                "fos_i2be_a_split_keeps_the_tables_of_the_pages_that_stay",
                "fos_gmu0o_3_3_protect_splits_a_mapping_and_joins_its_parts",
                "fos_gmu0o_3_3_an_area_that_grows_by_protect_stays_two_mappings",
                "fos_gmu0o_3_3_a_refused_protect_changes_nothing",
                "fos_gmu0o_3_3_a_reverse_walk_finds_what_was_split_or_joined",
                "fos_gmu0o_3_3_a_discarded_page_is_zero_and_the_others_stay",
                "fos_gmu0o_3_3_a_refused_discard_changes_nothing",
                "region_close_refuses_while_paying_for_cow_or_pinned_frames",
                "vmo_destroy_refuses_dma_pinned_physical_object",
                "vmo_discard_bytes_overflow_still_invalidates_translation",
            ],
        },
    ),
    "fos-drv-virtio": dict(
        root="drivers/fos-drv-virtio",
        targets={
            "src/lib.rs": ("lib", "fos_drv_virtio", "fos-drv-virtio"),
            "tests/drv02.rs": ("test", "drv02", "drv02"),
            "tests/drv02_console.rs": ("test", "drv02_console", "drv02_console"),
            "tests/drv03.rs": ("test", "drv03", "drv03"),
            "tests/drv04.rs": ("test", "drv04", "drv04"),
        },
        cases={
            "fos-drv-virtio": [
                "tests::slots_census_sees_duplicates_and_strays",
                "console::audit_tests::console_rejects_cross_queue_rx_tx_dma_aliasing",
                "net::audit_tests::nic_rejects_tx_header_alias_and_cross_queue_rx_tx_overlap",
                "ring::audit_tests::ring_queue_refuses_null_base_iova_even_with_nonzero_offset",
                "tests::disk_rejects_cross_request_dma_aliasing_header_write_and_identify_size_max",
            ],
            "drv02": [
                "drv02_ring_geometry_and_round_trip",
                "drv02_out_of_order_completion_never_reuses_live_descriptors",
                "drv02_hostile_used_ring_stops_the_queue",
                "drv02_refused_submissions_publish_nothing",
                "drv02_wraparound_differential",
                "drv02_disk_over_split_ring_end_to_end",
                "drv02_reset_forgets_chains_but_never_reuses_tokens",
            ],
            "drv02_console": [
                "drv02_console_round_trip",
                "drv02_entropy_is_exact_and_uncredited",
                "drv02_console_and_entropy_hostile_peers_stop",
                "drv02_console_and_entropy_refusals_change_nothing",
            ],
            "drv03": [
                "drv03_feature_selection_and_durability_report",
                "drv03_round_trip_frames_header_data_status",
                "drv03_out_of_order_completion_reaches_each_request",
                "drv03_hostile_completions_stop_the_disk",
                "drv03_flush_bounds_what_a_power_cut_loses",
                "drv03_refusals_change_nothing",
            ],
            "drv04": [
                "drv04_features_and_configuration",
                "drv04_multiqueue_layout",
                "drv04_control_queue_sets_pairs",
                "drv04_control_queue_fails_closed",
                "drv04_frames_exchange_with_test_peer",
                "drv04_receive_takes_a_count_the_device_left_alone",
                "drv04_hostile_peer_stops_the_device",
                "drv04_reset_returns_every_buffer_once",
                "drv04_refusals_change_nothing",
                "drv04_late_completion_after_reset_frees_nothing",
            ],
        },
    ),
    "fos-refine": dict(
        root="lab/fos-refine",
        targets={
            "src/lib.rs": ("lib", "fos_refine", "fos-refine"),
            "src/main.rs": ("bin", "fos-refine", None),
            "tests/refine.rs": ("test", "refine", "refine"),
            "tests/refine_e2e.rs": ("test", "refine_e2e", "refine_e2e"),
            "tests/sta01_device.rs": ("test", "sta01_device", "sta01_device"),
        },
        cases={
            "fos-refine": [
                "audit_tests::same_divergence_cause_distinguishes_reply_mismatches_and_rejects_non_shrinking_candidates",
            ],
            "refine": [
                "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04",
                "nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04",
                "nuc01_nuc02_objects_v1_differential_campaign_matches_reference_and_passes_lab04",
                "fos_1zh46_a_home_has_back_what_an_object_cost_as_in_the_reference",
                "fos_93u_minimizer_returns_a_one_minimal_failing_input",
                "fos_8s40_close_with_held_guest_agrees_with_reference_at_both_granules",
                "fos_we21_guest_transitions_agree_with_reference_and_forged_zeros_are_caught",
                "fos_gmu0o_9_cancel_severity_eleven_kinds_and_shutdown_during_user_cancel",
                "fos_3ujm_component_retirement_across_two_lab_cpus",
                "fos_3ujm_restricted_crossings_refuse_wrong_returns",
                "fos_3ujm_translation_and_fault_receipts_are_bound_to_actual_state",
                "fos_c288_unwind_validates_the_captured_user_prefix_before_cleanup",
            ],
            "refine_e2e": ["refine_e2e_harness_passes_controls"],
            "sta01_device": [
                "fos_im684_every_barrier_cut_recovers_the_protected_decision",
                "fos_im684_independent_redo_recovers_all_primary_persistence_masks",
                "fos_im684_torn_and_reordered_sectors_preserve_the_last_protected_cut",
                "fos_im684_protected_records_must_precede_their_commit",
                "fos_im684_missing_independence_or_proof_never_earns_recovery",
            ],
        },
    ),
    "fos-frame-mm": dict(
        root="frame/fos-frame-mm",
        targets={"src/lib.rs": ("lib", "fos_frame_mm", "fos-frame-mm")},
        cases={"fos-frame-mm": [
            "tests::covers_ram_above_512m_and_overflow_extents_with_quarantine_and_locking",
            "tests::fos_ay93u_a_missing_processor_is_named_and_the_pool_left_alone",
            "tests::fos_ay93u_the_check_waits_while_processors_arrive",
            "tests::holes_exhaustion_and_reuse",
            "tests::lends_heap_blocks_from_the_top_and_takes_only_those_back",
            "tests::refuses_bad_ranges_and_detects_lost_page",
            "tests::seeded_fault_modes_trigger_detectable_violations",
            "tests::sets_the_page_records_aside_for_good",
            "tests::failed_init_clears_partial_bitmap_and_extra_extents_before_reinit",
        ]},
    ),
    "fos-frame-pci": dict(
        root="frame/fos-frame-pci",
        targets={
            "src/lib.rs": ("lib", "fos_frame_pci", "fos-frame-pci"),
            "tests/frm10_pci.rs": ("test", "frm10_pci", "frm10_pci"),
        },
        cases={
            "fos-frame-pci": [
                "audit_tests::multifunction_upstream_port_requires_device_acs",
            ],
            "frm10_pci": [
            "frm10_mcfg_names_ecam_windows",
            "frm10_partial_bus_ranges_start_at_their_first_bus",
            "frm10_enumeration_follows_multifunction_rules",
            "frm10_bar_sizing_restores_every_register",
            "frm10_hostile_bars_are_refused_and_restored",
            "frm10_command_changes_only_named_bits_and_reads_back",
            "frm10_command_readback_must_show_the_change",
            "frm10_quiesce_clears_bus_mastering_on_every_function_reached",
            "frm10_claim_sizes_maps_and_decodes_the_first_virtio_blk",
            "frm10_caps_walk_the_list_in_order_and_refuse_hostile_pointers",
            "frm10_msix_places_the_table_and_pending_bits_inside_their_bars",
            "frm10_claim_places_msix_and_refuses_a_function_it_cannot_place",
            "frm10_caps_line_names_the_capability_ids_and_msix_placement",
            "frm10_lent_disk_checks_every_access_and_ends_with_bus_mastering_off",
            "frm10_lent_disk_reaches_only_what_it_checked",
            "frm10_lent_function_traps_a_doorbell_sharing_an_msix_page",
            "frm10_read_line_names_the_disk_its_capacity_and_digest",
            "frm10_volume_line_names_the_partition_and_what_blockd_refused",
            "frm10_write_line_names_the_data_partition_and_its_held_flush",
            "frm10_lent_nic_takes_its_pages_and_ends_with_bus_mastering_off",
            "frm10_nic_and_arp_lines_name_the_function_and_the_gateway",
            "frm10_lent_console_takes_four_pages_and_records_what_it_printed",
            "frm10_console_and_printed_lines_name_the_function_and_the_bytes",
            "frm10_isolation_keeps_q35_virtio_functions_apart",
            "frm10_isolation_follows_ports_and_acs",
            "frm10_isolation_splits_a_device_only_with_reset_and_acs",
            "frm10_isolation_refuses_an_unknown_topology",
            "frm10_mcfg_found_through_rsdp_and_xsdt",
            "frm10_mcfg_discovery_refuses_bad_tables",
            "frm10_loan_routes_one_msix_entry_and_masks_it_again_at_close",
            "frm10_irq_line_names_the_routed_entry_its_vector_and_deliveries",
            "frm10_msi_capability_parses_all_variants_and_refuses_hostile_configs",
            "frm10_capabilities_msi_and_msix_parsers_are_fuzz_clean",
        ]},
    ),
    "fos-frame-x86_64": dict(
        root="frame/fos-frame-x86_64",
        uefi=("x86_64",),
        targets={
            "src/lib.rs": ("lib", "fos_frame_x86_64", "fos-frame-x86_64"),
            "tests/frm02.rs": ("test", "frm02", "frm02"),
            "tests/two_roots.rs": ("test", "two_roots", "two_roots_x86_64"),
        },
        cases={
            "fos-frame-x86_64": [
                "acpi::audit_tests::walk_refuses_null_rsdp_without_invoking_reader_and_hpet_rejects_wraparound",
                "entry::audit_tests::in_first_leaves_addresses_past_entry_region_unchanged",
                "fb::audit_tests::validate_rejects_upper_half_canonical_addresses_and_24bpp_bitmask",
                "idt::audit_tests::interrupt_gate_rejects_null_ldt_and_non_ring0_selectors",
                "smp::audit_tests::reserve_rejects_overlapping_trampoline_and_stacks",
            ],
            "frm02": [
                "fos_10ij_x86_entry_plans_validate_before_privilege_transition",
                "fos_10ij_x86_gdt_tss_and_syscall_msrs_encode_the_ring_split",
                "fos_10ij_x86_broken_returns_break_a_rule_of_iretq_and_never_pass_the_check",
                "fos_91zi_x86_call_from_a_program_page_needs_the_gateway_there",
                "fos_10ij_x86_traps_accept_only_the_exact_site_state_and_order",
                "fos_10ij_x86_user_leaves_convert_in_place_and_recheck_exactly",
                "fos_64e_cpuid_required_features_and_individual_mask_refusals",
                "fos_64e_entropy_refuses_no_source_and_degenerate_inputs_and_scrubs_transfer",
                "fos_64e_paging_wx_non_global_canonicality_and_guard_page_unmap",
                "fos_721_idt_descriptors_fixup_lookup_and_markers",
                "fos_op9q_ecam_scan_and_quiesce_touch_only_checked_uncached_windows",
                "fos_op9q_claim_maps_virtio_blk_bars_uncached_and_decodes_memory",
                "fos_anc01_user_data_across_a_2mib_boundary_gets_its_own_window",
                "fos_w6zq5_an_image_across_three_blocks_still_maps",
                "fos_qjph_msix_table_page_alone_becomes_uncached_in_its_block",
                "fos_op9q_x86_acpi_lists_processors_interrupt_controllers_and_timers",
                "fos_op9q_x86_acpi_keeps_sparse_x2apic_numbering_up_to_its_bound",
                "fos_op9q_x86_acpi_refuses_a_damaged_madt_and_keeps_the_others",
                "fos_op9q_x86_acpi_refuses_a_damaged_fadt_or_hpet_and_keeps_the_others",
                "fos_op9q_x86_acpi_root_refusals_read_nothing_past_them",
                "fos_op9q_x86_acpi_lines_name_each_table_its_facts_or_its_refusal",
                "fos_op9q_x86_acpi_topology_lists_domains_and_distances",
                "fos_op9q_x86_acpi_topology_refuses_a_damaged_srat_or_slit",
                "fos_op9q_x86_acpi_fuzzed_tables_never_panic_and_keep_their_invariants",
                "fos_op9q_x86_acpi_fuzzed_roots_never_ask_a_wrapping_range_and_always_print",
                "fos_op9q_x86_acpi_msi_needs_a_fadt_that_allows_it",
                "fos_m65l_x86_topology_reads_the_apic_id_layout_from_cpuid",
                "fos_m65l_x86_topology_refuses_a_layout_cpuid_cannot_vouch_for",
                "fos_m65l_x86_topology_places_qemu_processors_and_numa_nodes",
                "fos_m65l_x86_topology_counts_what_the_tables_hold_and_refuses_what_they_cannot_place",
                "fos_m65l_x86_topology_needs_the_reading_processor_online_in_the_madt",
                "fos_w4qs_x86_smp_plans_the_enabled_processors_other_than_the_reader",
                "fos_w4qs_x86_smp_reserves_the_page_and_stacks_below_their_limits",
                "fos_w4qs_x86_smp_writes_the_startup_page_the_stub_expects",
                "fos_w4qs_x86_smp_starts_each_processor_in_turn_and_waits_on_the_pm_timer",
                "fos_gmu0o_3_2_x86_smp_waits_for_late_processors_out_of_one_reserve",
                "fos_w4qs_x86_smp_admits_a_report_only_inside_the_window_of_its_own_generation",
                "fos_w4qs_x86_smp_line_reports_counts_missing_and_refusals",
                "fos_jotdz_x86_loaded_entry_resume_and_stops_are_exact",
                "fos_lsuqz_x86_thread_state_starts_clear_and_takes_only_user_fs_bases",
                "fos_9xdjs_2_x86_thread_state_takes_only_user_gs_bases",
                "fos_3k4gv_x86_tick_goes_on_where_it_was",
                "fos_gmu0o_3_3_x86_a_loaded_program_goes_on_as_its_stop_allows",
                "fos_gmu0o_3_3_x86_a_program_of_a_space_goes_on_with_all_it_had",
                "fos_gmu0o_3_3_x86_program_entries_allow_what_they_say",
                "fos_gmu0o_3_3_pages_of_the_pool_have_an_entry_each",
                "fos_rl8q_msi_and_msix_vectors_allocate_through_irq_line_and_deliver",
                "fos_bezq_x86_seam_vectors_and_unsupported_classification",
                "fos_op9q_x86_acpi_dmar_ivrs_tpm2_and_pptt_parse_and_refuse_hostile_tables",
                "fos_op9q_x86_acpi_fuzzed_dmar_ivrs_tpm2_and_pptt_never_panic_and_keep_invariants",
                "fos_zyju8_the_page_of_the_probe_is_the_only_leaf_of_its_tables",
                "fos_zpsb_x86_watchpoints_stay_in_the_program_window",
                "fos_zpsb_x86_tasks_differ_in_every_register_they_check",
                "fos_zpsb_x86_a_task_says_what_it_lost",
                "fos_n1sn_an_nmi_is_placed_by_its_cs_and_then_by_the_exact_range",
                "fos_n1sn_each_place_has_its_gs_bases_whatever_the_program_chose",
                "fos_n1sn_ac_comes_back_only_inside_the_copy",
                "fos_n1sn_the_interrupted_program_shows_whatever_it_lost",
                "fos_yr6x_the_nmi_line_passes_only_with_every_place_and_both_watchdogs",
                "fos_n1sn_pauses_reach_both_a_window_and_a_whole_round",
                "fos_gmu0o_3_2_guards_of_thread_stacks_leave_the_map",
                "fos_a5lit_the_largest_image_fits_at_every_page",
            ],
            "two_roots_x86_64": [
                "fos_gmu0o_3_3_an_nmi_at_any_instruction_of_the_entry_part_leaves_no_trace",
                "fos_gmu0o_3_3_the_check_of_an_nmi_misses_none_of_its_ranges",
                "fos_gmu0o_3_3_the_model_finds_each_planted_mistake_of_the_entry_part",
                "fos_gmu0o_3_3_the_tables_map_the_entry_part_and_nothing_else",
            ],
        },
    ),
    "fos-frame-aarch64": dict(
        root="frame/fos-frame-aarch64",
        uefi=("aarch64",),
        targets={
            "src/lib.rs": ("lib", "fos_frame_aarch64", "fos-frame-aarch64"),
            "tests/frm03.rs": ("test", "frm03", "frm03"),
            "tests/two_roots.rs": ("test", "two_roots", "two_roots_aarch64"),
        },
        cases={
            "fos-frame-aarch64": [
                "discovery::audit_tests::fdt_blocks_rejects_v16_and_incompatible_versions",
                "markers::audit_tests::marker_buf_add_rolls_back_partial_write_fmt_overflow",
                "smp::audit_tests::redistributor_never_returns_frame_whose_sgi_base_hits_stack_base_or_past_region",
            ],
            "frm03": [
                "el0_image_rejects_aliases_and_permission_drift",
                "fos_typ_arm_features_refuse_armv80_lacking_pan_or_lse_or_bad_granule",
                "fos_typ_acpi_and_dtb_discovery_agree_on_qemu_virt_essentials",
                "fos_hoi_mmu_wx_esr_decoding_entropy_and_markers",
                "fos_op9q_arm_ecam_windows_map_device_list_and_quiesce_virt",
                "fos_op9q_arm_claim_maps_virtio_blk_bars_and_decodes_memory",
                "fos_w4qs_aarch64_smp_lists_the_enabled_processors_either_description_gives",
                "fos_w4qs_aarch64_smp_plans_reserves_and_records_what_a_secondary_reads",
                "fos_w4qs_aarch64_smp_starts_each_processor_through_cpu_on_inside_its_window",
                "fos_gmu0o_3_2_aarch64_smp_waits_for_late_processors_out_of_one_reserve",
                "fos_w4qs_aarch64_smp_line_reports_counts_missing_and_refusals",
                "fos_m65l_aarch64_topology_places_qemu_virt_by_pptt_and_cpu_map",
                "fos_m65l_aarch64_topology_counts_noncontiguous_ids_and_asymmetric_siblings",
                "fos_m65l_aarch64_topology_refuses_damaged_pptt_and_cpu_map",
                "fos_m65l_aarch64_numa_from_srat_and_slit_and_from_the_tree",
                "fos_m65l_aarch64_discovery_names_each_listed_processor",
                "fos_jotdz_arm_loaded_entry_resume_and_stops_are_exact",
                "fos_gmu0o_3_3_arm_program_entries_allow_what_they_say",
                "fos_gmu0o_3_3_arm_a_program_of_a_space_goes_on_with_all_it_had",
                "fos_gmu0o_3_3_pages_of_the_pool_have_an_entry_each",
                "fos_3k4gv_arm_tick_goes_on_where_it_was",
                "fos_gmu0o_3_3_arm_a_loaded_program_goes_on_as_its_stop_allows",
                "fos_bezq_arm_seam_vectors_and_16k_granule_classification",
                "fos_op9q_arm_dtb_acpi_and_pptt_parsers_are_fuzz_clean",
                "fos_zyju8_probe_page_breaks_before_it_makes_and_gives_the_window_back",
                "fos_zpsb_arm_each_processor_finds_its_own_redistributor",
                "fos_zpsb_arm_watchpoints_stay_in_the_program_window",
                "fos_zpsb_arm_tasks_differ_in_every_register_they_check",
                "fos_zpsb_arm_a_task_says_what_it_lost",
                "fos_10ij_arm_broken_returns_are_illegal_and_never_pass_the_check",
                "fos_vggb_every_program_draws_keys_of_its_own",
                "fos_vggb_a_cut_installation_mixes_two_sets_of_keys",
                "fos_vggb_a_task_signs_only_from_its_own_failed_check",
                "fos_vggb_the_key_line_names_the_first_miss",
                "fos_vggb_a_processor_signs_with_both_kinds_of_keys_or_not_at_all",
                "fos_91zi_arm_call_from_a_program_page_needs_the_gateway_there",
                "fos_gmu0o_3_2_guards_of_thread_stacks_leave_the_map",
                "fos_a5lit_the_largest_image_fits_at_every_page",
            ],
            "two_roots_aarch64": [
                "fos_gmu0o_3_3_a_program_and_the_kernel_get_back_all_that_was_theirs",
                "fos_gmu0o_3_3_the_model_misses_each_instruction_that_is_left_out",
                "fos_gmu0o_3_3_the_model_finds_each_planted_mistake_of_the_entry_part",
                "fos_gmu0o_3_3_the_tables_map_the_entry_part_and_nothing_else",
            ],
        },
    ),
    "fos-boot": dict(
        root="frame/fos-boot",
        uefi=("x86_64", "aarch64"),
        targets={
            "src/lib.rs": ("lib", "fos_boot", "boot-info"),
            "src/main.rs": ("bin", "fos-boot", "fos-boot"),
            "examples/linux_hello.rs": ("example", "linux_hello", None),
            "examples/linux_bench.rs": ("example", "linux_bench", None),
            "tests/boot.rs": ("test", "boot", "boot"),
        },
        cases={
            "boot-info": [
                "boot_info::tests::agrees_with_frm01_on_each_wire_bit",
                "boot_info::tests::rejects_partial_or_ambiguous_handoffs_before_use",
                "boot_info::tests::signed_probe_binds_all_inputs_before_handoff",
                "nucleus::tests::probe_refusals_keep_the_names_the_read_line_documents",
                "nucleus::tests::loaded_defects_change_one_field_and_reach_their_refusal",
                "nucleus::tests::loaded_program_allocation_failures_never_reach_ready",
                "nucleus::tests::loaded_program_failures_retire_it_and_fail_the_boot",
                "nucleus::tests::loaded_program_pages_and_stack_are_composed_exactly",
                "nucleus::tests::loaded_program_refuses_foreign_or_unsafe_images_before_running",
                "nucleus::tests::loaded_program_runs_after_the_fixed_one_and_retires",
                "nucleus::tests::supervisor_kills_the_first_instance_at_a_yield_and_restarts_it",
                "nucleus::tests::init_supervisor_orders_the_native_restart",
                "nucleus::tests::init_supervisor_refuses_overlap_and_a_second_restart",
                "nucleus::tests::fos_2yv79_the_audit_log_goes_on_in_its_oldest_block",
                "nucleus::tests::fos_v5cdz_a_refused_record_does_not_break_the_log",
                "nucleus::tests::fos_tm82l_large_files_change_in_place_and_keep_every_byte",
                "nucleus::tests::fos_tm82l_ext4_reads_place_each_extent_and_never_show_old_blocks",
                "nucleus::tests::fos_a5chj_a_pinned_file_loads_like_memory_and_only_with_its_digest",
                "nucleus::tests::fos_atbv8_a_checked_program_starts_again_until_its_file_changes",
                "nucleus::tests::fos_7tr81_1_a_volume_with_other_features_is_refused_or_only_read",
                "nucleus::tests::fos_9xdjs_3_every_block_of_a_directory_counts",
                "nucleus::tests::fos_9xdjs_3_a_directory_that_cannot_be_read_in_full_is_refused",
                "nucleus::tests::fos_i2zcc_a_block_write_touches_only_the_sectors_that_differ",
                "nucleus::tests::fos_i2zcc_written_contents_are_checked_on_the_disk",
                "nucleus::tests::fos_i2zcc_what_is_known_of_the_disk_is_what_it_holds",
                "nucleus::tests::fos_hs0yo_2_every_loan_of_the_disk_is_a_step",
                "nucleus::tests::fos_hs0yo_2_a_shortage_is_never_called_a_disk_error",
                "nucleus::tests::fos_hs0yo_2_a_full_heap_loses_no_bytes_at_close",
                "nucleus::tests::fos_hs0yo_2_no_way_to_write_back_asks_the_heap",
                "nucleus::tests::fos_hs0yo_2_a_refused_change_leaves_the_volume_as_it_was",
                "nucleus::tests::fos_hs0yo_2_a_sector_that_cannot_be_read_is_not_written",
                "nucleus::tests::fos_hs0yo_2_a_bad_sector_costs_no_more_at_the_next_try",
                "nucleus::tests::fos_hs0yo_2_a_place_that_has_failed_comes_last",
                "nucleus::tests::fos_hs0yo_2_no_change_meets_a_bad_place_again",
                "nucleus::tests::fos_hs0yo_2_a_sector_that_can_no_longer_be_read_is_waited_for",
                "nucleus::tests::fos_hs0yo_2_a_bad_sector_of_free_inodes_costs_one_call",
                "nucleus::tests::fos_hs0yo_2_no_sync_is_done_before_the_way_back",
                "nucleus::tests::fos_hs0yo_2_the_policy_has_room_for_a_change_whatever_is_open",
                "nucleus::tests::fos_hs0yo_3_a_file_is_found_by_each_of_its_paths",
                "nucleus::tests::fos_hs0yo_3_a_file_keeps_the_name_that_opened_it",
                "nucleus::tests::fos_hs0yo_3_a_name_can_go_when_the_volume_is_full",
                "nucleus::tests::fos_hs0yo_3_a_file_that_the_disk_refuses_is_found_by_each_path",
                "nucleus::tests::fos_hs0yo_3_a_file_on_the_disk_has_its_number",
                "nucleus::tests::fos_hs0yo_3_what_stays_does_not_fill_the_table",
                "nucleus::tests::fos_hs0yo_3_the_policy_knows_a_file_by_its_last_name",
                "nucleus::tests::fos_hs0yo_3_a_file_without_a_name_outgrows_its_buffer",
                "nucleus::tests::fos_hs0yo_3_an_open_file_outlives_its_name",
                "nucleus::tests::fos_hs0yo_3_what_the_disk_does_not_free_is_tried_again",
                "nucleus::tests::fos_hs0yo_3_the_last_of_two_names_counts",
                "nucleus::tests::fos_hs0yo_3_a_directory_with_a_refused_file_is_not_empty",
                "nucleus::tests::fos_hs0yo_3_an_open_file_keeps_a_path_that_the_kernel_takes",
                "nucleus::tests::fos_hs0yo_3_a_directory_is_synced_by_either_name",
                "nucleus::tests::fos_gmu0o_17_a_cut_while_a_name_is_added_leaves_the_directory_readable",
                "nucleus::tests::fos_gmu0o_17_a_cut_while_a_file_is_renamed_leaves_it_a_name",
                "nucleus::tests::fos_gmu0o_17_a_cut_while_a_directory_is_renamed_leaves_it_a_name",
                "nucleus::tests::fos_gmu0o_17_a_name_without_room_changes_nothing",
                "nucleus::tests::fos_gmu0o_17_what_a_name_costs",
                "nucleus::tests::fos_zp1uf_a_removed_link_or_device_frees_no_block_of_another_file",
                "nucleus::tests::fos_8sgz_a_socket_owns_one_inode_and_no_file_blocks_even_after_a_cut",
                "nucleus::tests::fos_8sgz_accept_and_connect_wait_for_opposite_changes",
                "nucleus::tests::fos_8sgz_a_woken_connect_rechecks_the_path_even_after_refill",
                "nucleus::tests::fos_8sgz_a_lost_last_name_keeps_the_queue_but_detaches_the_inode",
                "nucleus::tests::fos_8sgz_bind_needs_the_directory_the_policy_and_the_audit_log",
                "nucleus::tests::fos_9tcu_the_memory_mount_keeps_one_budget_per_zone",
                "nucleus::tests::fos_0wt7_no_process_starts_with_a_partial_table",
                "nucleus::tests::fos_0wt7_the_last_opening_keeps_its_flags_and_its_edge",
                "nucleus::tests::fos_9tcu_reserve_the_opening_before_changing_a_memory_file",
                "nucleus::tests::fos_9tcu_landlock_follows_the_memory_mount_through_proc",
                "nucleus::tests::fos_9tcu_memory_directory_keeps_every_byte_of_its_names",
                "nucleus::tests::fos_8sgz_sibling_cannot_steal_a_fifo_open_in_progress",
                "nucleus::tests::fos_8sgz_fifo_open_releases_both_reservations_on_interrupt",
                "nucleus::tests::fos_8sgz_fifo_alias_needs_a_record_before_the_first_byte",
                "nucleus::tests::fos_8sgz_fifo_names_need_their_own_right",
                "nucleus::tests::fos_8sgz_mknod_warden_device_and_lost_receipt",
                "nucleus::tests::fos_8sgz_unsupported_local_addresses_and_types_are_audited",
                "nucleus::tests::fos_4l01l_a_cut_while_a_link_or_a_second_name_comes_or_goes_loses_nothing",
                "nucleus::tests::fos_4l01l_a_device_file_on_the_volume_has_its_number",
                "nucleus::tests::fos_4l01l_a_file_with_every_name_it_can_have_gets_no_other",
                "nucleus::tests::fos_4l01l_a_link_is_on_the_disk_where_linux_puts_it",
                "nucleus::tests::fos_6ne5g_a_signal_leaves_the_rest_of_the_time",
                "nucleus::tests::fos_6ne5g_a_timer_that_rings_before_the_sleep_ends_the_wait",
                "nucleus::tests::fos_6ne5g_a_wait_says_for_what_and_until_when",
                "nucleus::tests::fos_6ne5g_an_edge_tells_of_each_caller_from_outside",
                "nucleus::tests::fos_6ne5g_an_edge_tells_what_becomes_of_a_connection",
                "nucleus::tests::fos_6ne5g_an_edge_tells_what_becomes_of_a_datagram_socket",
                "nucleus::tests::fos_6ne5g_an_edge_tells_when_a_connection_has_room_again",
                "nucleus::tests::fos_gmu0o_19_a_service_does_nothing_without_an_answer",
                "nucleus::tests::fos_gmu0o_19_a_lack_of_memory_takes_no_place",
                "nucleus::tests::fos_7jp8h_a_program_opens_channels_all_its_life",
                "nucleus::tests::fos_7jp8h_a_closed_channel_takes_along_what_it_carries",
                "nucleus::tests::fos_skwl8_a_refused_call_takes_nothing",
                "nucleus::tests::fos_skwl8_a_lack_of_memory_takes_nothing",
                "nucleus::tests::fos_skwl8_no_message_carries_its_own_way_out",
                "nucleus::tests::fos_7jp8h_a_program_opens_services_all_its_life",
                "nucleus::tests::fos_gmu0o_19_an_answer_with_a_place_needs_no_memory",
                "nucleus::tests::fos_gmu0o_19_a_handover_is_whole_or_says_so",
                "nucleus::tests::fos_gmu0o_19_a_call_that_the_journal_misses_gets_no_answer",
                "nucleus::tests::fos_k2d41_an_inode_has_the_times_where_linux_puts_them",
                "nucleus::tests::fos_sqciw_leave_is_for_one_change_only",
                "nucleus::tests::fos_no9pa_a_receipt_says_what_became_of_a_datagram",
                "nucleus::tests::fos_zqnn7_a_receipt_says_what_became_of_a_connection",
                "nucleus::tests::fos_zqnn7_a_write_that_ends_early_tells_what_went_out",
                "nucleus::tests::fos_zqnn7_shutdown_tells_the_peer_at_once",
                "nucleus::tests::fos_zqnn7_who_is_given_up_gets_a_reset",
                "nucleus::tests::fos_82bch_a_computing_child_forbids_waiting_for_a_silent_peer",
                "nucleus::tests::fos_82bch_a_datagram_burst_shares_one_look_with_a_runnable_child",
                "nucleus::tests::fos_82bch_a_runnable_child_cannot_lose_time_to_a_quiet_poll",
                "nucleus::tests::fos_82bch_an_end_has_storage_before_a_permit_is_taken_and_wakes_during_sleep",
                "nucleus::tests::fos_82bch_an_end_survives_close_and_child_exit_but_never_the_instance",
                "nucleus::tests::fos_82bch_closing_and_live_sockets_share_one_look",
                "nucleus::tests::fos_82bch_epoll_cannot_ask_for_a_private_stream_step",
                "nucleus::tests::fos_82bch_nonblocking_accept_polls_once_per_ready_turn",
                "nucleus::tests::fos_rhdgw_one_receive_queue_does_not_lose_the_other_reply",
                "nucleus::tests::fos_rhdgw_only_the_last_receiver_stops_the_card_and_a_failed_stop_sticks",
                "nucleus::tests::fos_rhdgw_replies_cross_one_or_two_processes_without_a_second_send",
                "nucleus::tests::fos_rhdgw_so_error_hears_one_reset_after_a_nonblocking_write",
                "nucleus::tests::fos_rhdgw_the_listener_hears_a_single_syn_during_another_turn",
                "nucleus::tests::fos_uuabw_only_the_last_close_loses_a_request_and_faults_take_no_bytes",
                "nucleus::tests::fos_uuabw_the_two_dispatchers_replay_the_local_streams",
                "nucleus::tests::fos_kd6q3_both_dispatchers_peek_twice_without_taking_a_byte",
                "nucleus::tests::fos_kd6q3_a_fault_in_the_second_vector_keeps_the_whole_stream",
                "nucleus::tests::fos_kd6q3_readv_faults_distinguish_streams_messages_and_counters",
                "nucleus::tests::fos_kd6q3_refusals_neither_send_nor_take_ordinary_data",
                "nucleus::tests::fos_kd6q3_waitall_resumes_inside_an_iovec_after_a_child_runs",
                "nucleus::tests::fos_kd6q3_an_interrupted_receive_returns_only_the_delivered_prefix",
                "nucleus::tests::fos_kd6q3_a_peek_requires_the_read_label_and_its_record",
                "nucleus::tests::fos_kd6q3_gaps_are_recorded_before_a_stream_moves",
                "nucleus::tests::fos_kd6q3_message_gaps_cannot_silence_each_other",
                "nucleus::tests::fos_sqciw_native_programs_ask_the_policy_for_the_disk",
                "nucleus::tests::fos_sqciw_a_signed_policy_counts_whole_or_not_at_all",
                "nucleus::tests::fos_pi7oj_statfs_counts_the_data_blocks_of_the_volume",
                "nucleus::tests::fos_75pq_a_card_caller_can_ask_twice_through_the_same_accept",
                "nucleus::tests::fos_1sq19_a_wait_and_another_process_use_none_of_the_childs_cpu",
                "nucleus::tests::fos_1sq19_inconsistent_cpu_samples_cannot_pay_for_a_turn",
                "nucleus::tests::fos_gmu0o_3_3_a_child_that_the_region_cannot_pay_for_does_not_begin",
                "nucleus::tests::fos_gmu0o_3_3_a_program_that_the_region_cannot_pay_for_replaces_nobody",
                "nucleus::tests::fos_gmu0o_3_3_a_child_without_memory_in_the_kernel_does_not_begin",
                "nucleus::tests::fos_gmu0o_3_3_a_thread_without_memory_does_not_begin",
                "nucleus::tests::fos_gmu0o_3_3_a_crowd_of_children_begins_one_after_the_other",
                "nucleus::tests::fos_gmu0o_3_3_children_that_nobody_waited_for_count_too",
                "nucleus::tests::fos_gmu0o_3_3_a_space_that_does_not_end_tells_why",
                "nucleus::tests::fos_pi7oj_an_empty_file_has_no_block",
                "nucleus::tests::fos_75pq_shutdown_checks_the_descriptor_then_the_mode",
                "nucleus::tests::fos_75pq_shutdown_keeps_pollout_and_drains_both_dispatchers",
                "nucleus::tests::fos_p3cu_an_interrupted_connect_leaves_one_unsettled_handshake",
                "nucleus::tests::fos_p3cu_an_interrupted_write_keeps_only_the_paid_prefix",
                "nucleus::tests::fos_p3cu_bad_clock_cannot_ring_a_linux_timer",
                "nucleus::tests::fos_p3cu_fragmented_download_keeps_its_reserved_tail",
                "nucleus::zone_files::tests::fos_9xdjs_2_stat_line_is_the_recorded_one",
                "nucleus::zone_files::tests::fos_tak1_task_paths_follow_a_thread_and_expire_with_it",
                "nucleus::zone_files::tests::fos_9xdjs_2_status_has_the_recorded_lines",
                "nucleus::zone_files::tests::fos_9xdjs_2_maps_follow_the_memory_of_the_process",
                "nucleus::zone_files::tests::fos_9xdjs_2_cpuinfo_is_that_of_the_machine",
                "nucleus::zone_files::tests::fos_9xdjs_2_meminfo_adds_up",
                "nucleus::zone_files::tests::fos_9xdjs_2_processor_sets_and_lists",
                "nucleus::zone_files::tests::fos_9xdjs_2_every_tier_0_path_is_there",
                "nucleus::zone_files::tests::fos_9xdjs_2_what_is_not_the_zones_is_not_there",
                "nucleus::zone_files::tests::fos_gmu0o_3_7_what_a_process_has_is_for_those_with_no_rules_of_their_own",
                "nucleus::zone_files::tests::fos_9xdjs_2_a_program_has_its_strings_in_one_piece",
                "nucleus::zone_files::tests::fos_6e1q9_a_pinned_program_learns_where_it_finds_itself",
                "nucleus::zone_files::tests::fos_9xdjs_2_affinity_is_the_grant",
                "nucleus::zone_files::tests::fos_pi9y_the_console_writes_to_the_same_limit_as_linux",
                "nucleus::zone_files::tests::fos_kz7jx_sysinfo_says_what_proc_says",
                "nucleus::zone_files::tests::fos_kz7jx_sysinfo_writes_all_of_it_or_nothing",
                "nucleus::tests::fos_axctx_boot_cfg_probe_overrides_refused_for_granted_executables",
                "nucleus::pair::tests::a_client_is_served_through_the_route_by_the_ready_run",
                "nucleus::pair::tests::a_run_stopped_before_the_console_is_told_as_not_performed_and_the_next_serves",
                "nucleus::pair::tests::a_run_stopped_after_the_console_is_told_as_uncertain_and_never_repeated",
                "nucleus::pair::tests::a_suspended_run_reaches_the_console_only_once_it_is_resumed",
                "nucleus::pair::tests::both_programs_are_scrubbed_whatever_ends_the_pair",
                "nucleus::regions::tests::fos_gmu0o_3_3_every_end_of_a_region_takes_its_address_spaces_along",
                "nucleus::regions::tests::fos_gmu0o_3_3_a_region_does_not_close_without_the_proof_for_each_space",
                "nucleus::zone_files::tests::audit_zone_files_pid_wrap_fds_capacity_and_landlock_proc_fd_denial",
            ],
            "fos-boot": [
                "cfg::tests::parses_valid_boot_cfg_and_rejects_malformed_inputs",
                "cfg::tests::parses_pe_exec_range_and_rejects_wx_or_overlapping_sections",
            ],
            "boot": [
                "fos_boot_links_both_frame_arch_crates_safely",
                "only_successful_exit_can_supply_frames",
                "fos_a5lit_an_image_is_refused_for_its_size_and_not_for_its_place",
                "kernel_inspection_stages_bytes_and_rejects_probe",
                "boot_disk_read_refuses_before_touching_and_ends_with_bus_mastering_off",
                "boot_volume_finds_the_esp_through_blockd_and_reads_only_inside_it",
                "boot_volume_rereads_the_sealed_bootfs_page_from_its_esp",
                "esp_lookup_maps_bytes_along_clusters_of_several_sectors",
                "boot_data_write_holds_its_flush_until_the_block_is_on_disk",
                "boot_gateway_resolution_reads_the_mac_first_and_ends_with_bus_mastering_off",
                "boot_gateway_request_and_reply_are_net01_arp",
                "boot_console_line_names_the_arch_and_attempt",
                "boot_console_prints_one_line_with_bus_mastering_on_only_for_it",
                "boot_disk_first_read_completes_by_the_routed_interrupt",
                "fos_no9pa_the_card_listens_from_one_call_to_the_next",
                "fos_bufr8_frm17_three_backend_conformance_and_seeded_divergences",
            ],
        },
    ),
    "fos-frame-api": dict(
        root="frame/fos-frame-api",
        targets={
            "src/lib.rs": ("lib", "fos_frame_api", "fos-frame-api"),
            "tests/frm04_frm08.rs": ("test", "frm04_frm08", "frm04_frm08"),
            "tests/frm05_frm17.rs": ("test", "frm05_frm17", "frm05_frm17"),
            "tests/frm09_iommu.rs": ("test", "frm09_iommu", "frm09_iommu"),
            "tests/frm12_virt.rs": ("test", "frm12_virt", "frm12_virt"),
            "tests/frm14_power.rs": ("test", "frm14_power", "frm14_power"),
            "tests/frm15_granule16k.rs": ("test", "frm15_granule16k", "frm15_granule16k"),
            "tests/frm16_unwind.rs": ("test", "frm16_unwind", "frm16_unwind"),
            "tests/threads.rs": ("test", "threads", "threads"),
        },
        doctests=(
            "IrqCx",
            (
                ("src/mmu.rs", ("mmu::Perm", "mmu::TableEntry")),
                ("src/time.rs", "time::IrqCx"),
            ),
        ),
        cases={
            "fos-frame-api": [
                "acpi::audit_tests::parse_ivrs_rejects_overlapping_device_ranges_and_cross_scope_ivmds",
                "granule16k::audit_tests::granule16k_rejects_physical_wx_aliasing_until_retired",
                "iommu::audit_tests::dma_direction_constrains_read_and_write_permissions",
                "iommu::audit_tests::ingest_dmar_rmrrs_refuses_multihop_and_subhierarchy_scopes",
                "iommu::audit_tests::post_admission_all_peripherals_reserved_window_checks_trust_domain",
                "mmu::audit_tests::huge_split_advances_root_gen_so_parked_cpu_flushes_on_wake",
                "power::audit_tests::rest_refuses_u64_deadline_overflow_without_panic_or_wrap",
                "smp::audit_tests::offline_cpu_rejects_drain_and_clears_stale_queued_ipis",
                "time::audit_tests::fire_deadlines_saturates_u128_early_ppm_instead_of_wrapping",
                "virt::audit_tests::migrate_vcpu_enforces_speculative_mitigations_and_vmx_snapshot_preserves_invariants",
                "virt::audit_tests::svm_migration_never_collides_live_asids_across_vms",
            ],
            "frm04_frm08": [
                "fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting",
                "fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe",
                "fos_7pojb_one_block_serves_slots_and_whole_pages",
                "fos_7pojb_the_heap_grows_to_its_limit_and_gives_every_block_back",
                "fos_7pojb_objects_lie_only_in_pages_that_the_heap_has",
                "fos_7pojb_what_others_do_meanwhile_decides_who_needs_the_block",
                "fos_7pojb_dirty_pages_and_wrong_books_stay_out_of_circulation",
                "fos_gmu0o_20_the_heaps_lock_is_taken_only_to_fill_a_cache_or_to_make_room",
                "fos_gmu0o_20_nothing_is_refused_that_the_caches_and_empty_blocks_can_serve",
                "fos_gmu0o_20_a_cache_opens_only_while_there_is_enough",
                "fos_gmu0o_20_an_object_comes_back_once",
                "fos_gmu0o_20_making_room_ends_with_the_first_block_that_leaves",
                "fos_hs0yo_2_the_kept_block_serves_one_caller_at_a_time",
                "fos_hs0yo_2_a_page_that_outlives_its_step_is_an_error",
                "fos_10ij_reject_noncanonical_return_state_and_off_gateway_traps",
                "fos_10ij_one_wrong_value_is_enough_to_refuse_a_return",
                "fos_10ij_return_line_names_the_first_miss",
                "fos_91zi_a_native_call_counts_only_at_its_own_stub",
                "fos_gmu0o_3_7_a_linux_exit_code_is_the_low_byte_of_its_argument",
                "fos_zpsb_vggb_migration_vector_watchpoint_and_interrupted_key_isolation",
                "fos_n1sn_yr6x_smap_swapgs_nested_nmi_and_second_watchdog_after_abandonment",
                "section_36_7_boot_to_userspace_contract_simulation_both_isas",
                "fos_1kc_masked_tsc_deadline_lapic_calibration_and_monotonic_clock",
                "fos_dan_masked_already_due_exact_one_wake_wheel_and_irq_cx",
                "fos_5530c_deadlines_wake_in_order_and_never_early",
                "fos_jotdz_loaded_image_layout_and_call_sites",
                "fos_jotdz_loaded_record_order_and_line",
                "fos_1njuo_a_window_takes_what_lies_in_it_and_knows_the_used_blocks",
                "fos_mgrdz_wrapping_clock_keeps_time_across_wraps",
                "fos_m9w0_a_running_program_gains_no_executable_page",
                "fos_pi7oj_linux_calls_count_user_entries_across_programs",
                "fos_3k4gv_loaded_record_takes_ticks_of_linux_programs_only",
                "fos_902ae_percpu_preempt_guard_ipi_and_watchdog_route_probing",
                "fos_i1e28_cross_cpu_clock_pair_accounting_missing_pair_single_cpu_and_wrap",
                "fos_i1e28_the_clock_probe_sees_every_pair_whatever_the_pace",
                "fos_qoppz_1_one_shot_rate_is_free_of_the_delay_to_see_it",
                "fos_qoppz_1_paravirtual_page_gives_the_time_or_says_why_not",
            ],
            "frm05_frm17": [
                "fos_zyju8_a_mapping_inside_or_around_another_is_refused",
                "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k",
                "fos_5oti_x86_pcid_ownership_lru_rollover_and_sentinel_guard",
                "fos_lpmw_arm_asid_rollover_pinning_bbm_and_secret_guard",
                "fos_0pmt_parked_and_offline_cpu_retirement_on_wake",
                "fos_okdo_separate_icache_publication_across_cores",
                "fos_hmyw_huge_page_split_bbm_delayed_ack_and_parked_reader",
                "fos_2b2f_simulated_frame_seam_vectors_and_unchanged_ownership_hand_trace",
                "fos_zyju8_probe_names_each_omitted_step_on_every_cpu_count",
                "fos_zyju8_probe_leaves_the_address_alone_when_a_processor_is_missing",
                "fos_zyju8_probe_line_says_what_failed",
                "fos_zpsb_two_tasks_visit_every_processor_and_never_meet",
                "fos_zpsb_a_register_that_is_not_moved_is_found",
                "fos_zpsb_a_seeded_loss_reaches_one_turn",
                "fos_n1sn_the_owner_is_interrupted_last_and_only_when_the_other_was_sound",
                "fos_gmu0o_3_3_bytes_of_a_page_are_where_they_belong",
            ],
            "frm09_iommu": [
                "fos_jkt9_topology_reserved_windows_and_partial_reset_group_refusal",
                "fos_glhb_dma_rights_direction_cache_coherence_and_msix_granule_refusal",
                "fos_k5lp_synchronous_host_and_device_atc_invalidation_before_reuse",
                "fos_mkj2_interrupt_remapping_three_families_sparse_ids_and_stale_vector_block",
                "fos_pwgh_wedged_hardware_drain_timeout_retains_charged_quarantine_across_retries",
            ],
            "frm12_virt": [
                "fos_n6iz_qualified_vm_capabilities_save_state_coupling_and_el2_gating",
                "fos_dzz6_deny_masked_cpu_features_and_disallowed_msrs_preserving_host_state",
                "fos_mh4p_arm_el2_entry_exception_return_and_cross_vcpu_isolation",
                "fos_f5t6_retire_stale_stage2_translations_and_interrupt_bindings",
                "fos_e4yk_save_migrate_and_restore_vmx_and_svm_contexts",
            ],
            "frm14_power": [
                "fos_uf3v8_idle_cancel_wake_mwait_fallback_and_power_transitions",
                "fos_uf3v8_a_cancelled_wake_never_ends_the_rest",
                "fos_uf3v8_the_guest_ends_as_asked_and_never_resets_after_a_failure",
            ],
            "frm15_granule16k": [
                "fos_zshh_16k_tables_32m_l2_blocks_forbid_l1_and_split_boundary",
                "fos_ypox_separate_4k_elf_permissions_sharing_16k_host_granule",
                "fos_eaj1_firmware_handoff_retries_preserve_accepted_gen_and_16k_extents",
                "fos_iwm4_mediate_subpage_bar_and_tpm_locality_refuse_crossings",
                "fos_33nn_heterogeneous_topology_and_clock_exclude_delayed_cpu",
                "fos_zjfz_apple_dart_16k_isolation_preserves_neighbor_sentinel",
                "fos_844r_g5_matrix_detects_missing_g3_workload_distinct_from_app_and_recovery",
            ],
            "frm16_unwind": [
                "fos_3ujm_interrupt_stack_pivot_at_every_ownership_change",
                "fos_3ujm_retirement_fences_new_pins_and_preserves_failed_return",
                "fos_3ujm_only_the_owner_can_activate_a_stack",
                "fos_3ujm_partial_holds_cannot_be_recorded_twice",
                "fos_3ujm_nested_faults_preserve_other_owners_and_deferred_stops",
            ],
            "threads": [
                "fos_gmu0o_3_2_a_stack_word_refuses_what_is_not_its_turn",
                "fos_gmu0o_3_2_a_processor_leaves_only_for_a_stack_it_gets",
                "fos_gmu0o_3_2_a_thread_finds_its_registers_on_every_processor",
                "fos_gmu0o_3_2_a_new_thread_finds_its_first_frame",
                "fos_gmu0o_3_2_two_processors_on_one_stack_do_not_go_unseen",
                "fos_gmu0o_3_2_a_seat_lends_from_the_call_until_the_leave",
                "fos_gmu0o_3_2_a_guard_page_names_its_stack",
                "fos_gmu0o_3_2_a_rate_never_wakes_anybody_too_early",
            ],
        },
    ),
    "fos-frame-unwind": dict(
        root="sys/fos-frame-unwind",
        targets={
            "src/lib.rs": ("lib", "fos_frame_unwind", None),
            "tests/user_unwind.rs": ("test", "user_unwind", "user_unwind"),
        },
        cases={
            "user_unwind": [
                "fos_c288_user_unwind_stops_at_protected_boundary_and_rejects_corrupt_tables",
                "fos_c288_independent_wire_image_checks_every_cut_and_range_edge",
                "fos_c288_invalid_late_frame_never_runs_an_earlier_destructor",
                "fos_c288_the_protected_suffix_cannot_affect_cleanup",
                "fos_c288_recursion_is_bounded_and_double_panic_stops_at_the_failing_frame",
            ],
        },
    ),
    "depotd": dict(
        root="services/depotd",
        targets={
            "src/lib.rs": ("lib", "depotd", "depotd"),
            "src/main.rs": ("bin", "depotd", None),
            "tests/sta05.rs": ("test", "sta05", "sta05"),
            "tests/sta05_e2e.rs": ("test", "sta05_e2e", "sta05_e2e"),
        },
        cases={
            "depotd": [
                "tests::hosted_open_records_parent_sync_order_for_created_dirs",
                "tests::collector_gen_refuses_advancing_to_u64_max_without_writing_wal",
            ],
            "sta05": [
                "fos_7iv_only_verified_quarantine_reaches_a_signed_root",
                "fos_247_writable_alias_cannot_change_a_sealed_source",
                "fos_3dj_layers_mask_only_inherited_paths_and_reject_bad_archives",
                "fos_fxx_tampered_payload_fails_seal_and_leaves_manifest_unreachable",
                "fos_ls4_cancelled_install_reclaims_orphan_preserving_rooted_neighbor",
                "fos_o51_restart_fences_sweep_and_reopen_pins_preserves_live_kernel_mapping",
                "fos_s6s_crash_on_both_sides_of_provisional_pin_transfer",
                "fos_uuz_paused_mark_dedup_recreate_and_restart_block_stale_sweep",
                "sta05_fresh_eyes_hardening_reopen_monotonic_gen_pub_seq_and_input_validation",
                "hosted_object_reads_refuse_symlinks_and_bound_dedup_reads",
                "hosted_open_refuses_symlinked_journal_without_writing_target",
                "hosted_promote_signed_and_publish_root_hold_store_lock_atomically",
                "hosted_stale_handle_cannot_sweep_newly_rooted_object_or_corrupt_wal",
                "hosted_stale_handle_must_not_serve_revoked_signed_root_or_clear_fence",
                "hosted_store_lock_bounds_wait_and_returns_store_busy",
                "hosted_write_object_syncs_ancestor_dirs_and_rejects_symlink_ancestors",
                "hosted_object_reads_and_dedup_refuse_symlinked_store_dirs",
                "hosted_sweep_refuses_symlinked_object_dir_without_deleting_outside_file",
                "hosted_sweep_refuses_non_regular_object_and_keeps_missing_object_ok",
                "hosted_write_object_refuses_fifo_and_allows_regular_file_replace",
                "hosted_store_lock_refuses_symlinked_or_non_directory_root_after_open",
                "hosted_open_with_duration_max_waits_without_overflow_panic",
                "hosted_open_syncs_parent_of_created_root_and_skips_sync_when_existing",
                "hosted_journals_enforce_writer_reader_symmetry_and_preserve_valid_logs",
                "read_hosted_on_nonexistent_dir_returns_not_found_and_detects_later_creation",
            ],
            "sta05_e2e": [
                "sta05_g1_integrated_e2e_simulated_and_hosted",
                "sta05_g2_integrated_e2e_simulated_and_hosted",
            ],
        },
    ),
    "hosted-plane": dict(
        root="services/hosted-plane",
        targets={
            "src/lib.rs": ("lib", "hosted_plane", "hosted-plane"),
            "src/main.rs": ("bin", "hosted-plane", "hosted-plane-main"),
            "tests/agt08_agt09.rs": ("test", "agt08_agt09", "agt08_agt09"),
            "tests/hst02.rs": ("test", "hst02", "hst02"),
            "tests/hst03.rs": ("test", "hst03", "hst03"),
            "tests/hst04.rs": ("test", "hst04", "hst04"),
            "tests/rel05.rs": ("test", "rel05", "rel05"),
            "tests/rel06.rs": ("test", "rel06", "rel06"),
            "tests/sec05.rs": ("test", "sec05", "sec05"),
            "tests/sec06.rs": ("test", "sec06", "sec06"),
            "tests/sec08.rs": ("test", "sec08", "sec08"),
            "tests/sec11.rs": ("test", "sec11", "sec11"),
            "tests/sta07.rs": ("test", "sta07", "sta07"),
            "tests/sta09.rs": ("test", "sta09", "sta09"),
            "tests/sta10_sta11.rs": ("test", "sta10_sta11", "sta10_sta11"),
            "tests/sta01_hosted_mmr.rs": ("test", "sta01_hosted_mmr", "sta01_hosted_mmr"),
            "tests/deadlocks.rs": ("test", "deadlocks", "deadlocks"),
        },
        cases={
            "hosted-plane": [
                "audit::tests::fos_hvqp0_1_a_service_is_named_by_the_digest_of_its_token",
                "audit::tests::fos_hvqp0_1_each_record_names_its_place",
                "audit::tests::fos_hvqp0_1_every_record_in_the_source_has_a_rule",
                "audit::tests::fos_audit_unnormalized_gap_and_repeated_intent_must_withhold_non_use",
                "audit::tests::fos_59004_from_records_for_omits_hidden_records_and_keeps_sequence_gaps_fail_closed",
                "audit::tests::part_58993_wide_u64_attempt_never_wraps_negative",
                "audit::tests::fos_59587_hidden_unexplained_record_withholds_non_use_without_leaking_seq",
                "audit::tests::fos_60300_checkpoint_for_scopes_gaps_and_counts_to_closure_and_preserves_digest",
                "audit::tests::fos_60300_remap_gap_seqs_replaces_raw_positions_before_checkpoint_digest",
                "audit::tests::fos_60511_verify_use_withholds_on_gaps_and_truncated_history",
                "audit::tests::use_certificate_withholds_on_any_matching_gap_subtree_not_named_other",
                "audit::tests::truncated_history_withholds_honest_certificates_and_refutes_proven_violations_in_both_verifiers",
                "audit::tests::certificates_bind_to_their_checkpoint_digest_after_all_refutations",
                "bus::approval_tests::fos_9is0m_2_an_approval_is_for_one_effect",
                "bus::approval_tests::fos_9is0m_2_an_effect_in_the_words_of_a_caller_counts_for_nothing",
                "bus::approval_tests::fos_9is0m_2_files_that_change_in_between_stop_a_promotion",
                "bus::approval_tests::fos_phl4l_2_the_server_finishes_a_change_of_its_vault",
                "bus::approval_tests::fos_zckc7_12_an_approval_names_the_leases_that_force_overrides",
                "bus::approval_tests::fos_zckc7_19_a_reference_works_for_the_session_that_got_it",
                "bus::approval_tests::fos_zckc7_19_an_approval_names_the_session_that_gets_the_reference",
                "bus::approval_tests::fos_zckc7_3_a_cut_before_the_effect_is_an_unknown_outcome",
                "bus::approval_tests::fos_zckc7_3_a_damaged_record_never_becomes_an_approval",
                "bus::approval_tests::fos_zckc7_3_a_refused_effect_or_record_costs_nothing",
                "bus::approval_tests::fos_zckc7_3_an_approval_survives_restarts_and_works_once",
                "bus::approval_tests::fos_zckc7_3_an_expired_approval_stays_expired",
                "bus::approval_tests::fos_zckc7_3_an_old_log_opens_without_its_approvals",
                "bus::approval_tests::fos_zckc7_3_approvals_agree_with_a_small_model",
                "bus::approval_tests::fos_zckc7_6_a_vault_without_a_passphrase_stays_locked",
                "bus::approval_tests::fos_zckc7_6_no_effect_begins_without_its_approval",
                "bus::approval_tests::fos_approval_list_agent_vs_operator_visibility",
                "bus::approval_tests::fos_approval_list_caps_at_50_ordered_with_truncated_marker",
                "bus::approval_tests::fos_approval_list_five_states_matches_status_and_survives_restart",
                "bus::approval_tests::fos_approval_list_marks_each_entry_with_its_own_proposer",
                "bus::approval_tests::fos_60584_a_locked_vault_lets_nothing_into_the_depot",
                "bus::approval_tests::fos_60584_workspace_edit_refuses_credential_on_disk_before_snapshotting",
                "bus::approval_tests::fos_60584_workspace_promote_refuses_credential_on_disk_before_snapshotting",
                "bus::approval_tests::fos_60584_oci_import_requires_custody_and_refuses_protected_layers",
                "bus::approval_tests::fos_zckc7_15_workspace_promote_refuses_protected_file_names_and_locked_vault",
                "bus::approval_tests::fos_cn2z0_swarm_run_refuses_protected_file_before_intent_with_no_side_effects",
                "bus::approval_tests::fos_644h7_a_crash_is_sealed_only_with_an_approval",
                "bus::approval_tests::fos_644h7_a_refused_seal_leaves_the_crash_as_it_was",
                "bus::approval_tests::fos_644h7_a_restart_leaves_nothing_to_seal",
                "bus::approval_tests::fos_644h7_an_approval_does_not_fit_another_crash_with_the_same_id",
                "bus::lease_tests::fos_j446s_a_rebuild_never_loses_the_saved_view",
                "bus::lease_tests::fos_zckc7_11_a_lease_covers_what_is_below_its_path",
                "bus::lease_tests::fos_zckc7_11_a_lease_ends_by_itself_and_its_holder_is_too_late",
                "bus::lease_tests::fos_zckc7_11_a_record_about_another_lease_is_refused",
                "bus::lease_tests::fos_zckc7_11_a_renewal_moves_the_end_and_keeps_the_token",
                "bus::lease_tests::fos_zckc7_11_a_swarm_run_stops_at_live_leases_and_passes_ended_ones",
                "bus::lease_tests::fos_zckc7_12_a_leased_file_changes_only_by_force",
                "bus::lease_tests::fos_zckc7_13_no_workspace_call_reads_the_whole_log",
                "bus::lease_tests::fos_zckc7_13_workspace_projection_incremental_and_vault_custody_cached",
                "bus::lease_tests::fos_zckc7_9_a_released_lease_is_gone_and_no_number_comes_back",
                "bus::lease_tests::fos_zckc7_9_an_old_log_opens_and_the_numbers_go_on_above_it",
                "bus::lease_tests::fos_zckc7_9_both_calls_agree_with_a_small_model",
                "bus::one_writer_tests::refresh_reloads_only_what_others_changed",
                "bus::recorded_tests::fos_1hy83_dry_run_refuses_every_method_without_preview_and_touches_nothing",
                "bus::recorded_tests::fos_hvqp0_1_a_change_refutes_a_certificate",
                "bus::recorded_tests::fos_3uuir_a_repeated_request_acts_once",
                "bus::recorded_tests::fos_a593e_a_call_that_the_log_may_have_says_so",
                "bus::recorded_tests::fos_zckc7_20_no_effect_comes_before_its_record",
                "bus::recorded_tests::fos_zckc7_23_a_restore_syncs_as_often_for_a_long_log",
                "bus::recorded_tests::fos_hvqp0_1_what_no_record_explains_is_not_certified",
                "bus::recorded_tests::fos_zckc7_5_a_refusal_says_what_was_written",
                "bus::recorded_tests::fos_zckc7_15_protected_text_reaches_no_record",
                "bus::recorded_tests::fos_zckc7_15_the_log_gives_what_was_confirmed",
                "bus::recorded_tests::fos_zckc7_16_a_taken_name_stops_one_request",
                "bus::recorded_tests::fos_zckc7_16_no_operation_id_stops_the_server",
                "bus::recorded_tests::fos_zckc7_18_an_operation_id_names_one_request",
                "bus::recorded_tests::fos_zckc7_7_a_refusal_without_a_record_is_counted",
                "bus::recorded_tests::fos_zckc7_7_an_edited_script_stays_executable",
                "bus::recorded_tests::fos_zckc7_7_each_refusal_stands_without_its_record",
                "bus::recorded_tests::fos_3a9uy_a_message_of_another_session_looks_like_no_message",
                "bus::recorded_tests::fos_644h7_crash_and_service_reads_warn_when_crash_flush_fails",
                "bus::recorded_tests::fos_644h7_full_harvest_table_returns_harvest_history_full_and_never_blocks_seal_core",
                "bus::recorded_tests::fos_9is0m_1_session_register_records_issued_at_ms_and_replays_boundaries",
                "bus::recorded_tests::lane1_sixth_p1_every_log_writer_in_table_has_key_or_reason",
                "bus::recorded_tests::fos_j446s_a_read_only_session_changes_nothing_at_either_socket",
                "bus::recorded_tests::fos_j446s_a_read_uses_up_no_approval_and_gives_out_no_token",
                "bus::recorded_tests::fos_j446s_a_read_only_session_gets_no_stored_answer_of_a_change",
                "bus::recorded_tests::fos_j446s_no_introduction_widens_a_read_only_session",
                "bus::recorded_tests::lane1_sixth_p1_five_unkeyed_methods_must_not_run_twice",
                "bus::recorded_tests::lane1_sixth_p2_wide_u64_numbers_never_turn_negative_in_bus",
                "bus::recorded_tests::lane1_sixth_p3_graph_mutations_return_scope_local_cut_generation",
                "bus::recorded_tests::lane1_sixth_p3_password_login_is_not_offered_in_catalogue",
                "bus::recorded_tests::fos_59004_other_session_audit_methods_hide_mail_and_recipient",
                "bus::recorded_tests::fos_ckj7_clock_step_back_and_jump_ahead_revert_trial",
                "bus::recorded_tests::fos_ckj7_failing_disk_during_auto_revert_leaves_nothing_half_done_and_retries",
                "bus::recorded_tests::fos_ckj7_legacy_deadline_tick_log_opens_and_ends_only_by_eval",
                "bus::recorded_tests::fos_ckj7_trial_start_refuses_preexisting_trial_revert_op_id",
                "bus::recorded_tests::fos_ckj7_trial_uses_server_clock_not_caller_now_tick",
                "bus::recorded_tests::fos_rel05_plane_doctor_closed_and_restarting_states",
                "bus::recorded_tests::fos_rel05_plane_doctor_service_state_matrix",
                "bus::recorded_tests::fos_zckc7_17_non_owner_refused_and_approved_grant_succeeds",
                "bus::recorded_tests::fos_zckc7_17_overflow_refused_before_record_and_damaged_grant_refused",
                "bus::recorded_tests::fos_zckc7_17_owner_grant_raises_provider_budget_across_restart",
                "bus::recorded_tests::fos_zckc7_17_repeat_grant_replays_receipt_without_double_granting",
                "bus::recorded_tests::part_58882_d1_fresh_plane_doctor_is_healthy_with_depot_did_not_run",
                "bus::recorded_tests::part_b_58875_ambiguous_zone_only_refuses_that_zone_with_remediation",
                "bus::recorded_tests::part_b_reopen_settles_zone_replace_leftovers_across_every_cut",
                "bus::recorded_tests::part_b_review_2_locked_zones_dir_skips_cleanup",
                "bus::recorded_tests::part_b_review_3_zones_file_or_error_never_blocks_startup_and_materialize_retries",
                "bus::recorded_tests::part_d_58896_3_system_principals_reserved_from_sessions_and_used_for_refusals",
                "bus::recorded_tests::stranger_mail_other_session_probes_op_id_atlas_and_workspace_atlas",
                "bus::recorded_tests::stranger_approved_undo_shows_exact_edits_to_operator_and_undoes_only_those",
                "bus::recorded_tests::stranger_m2_atlas_rebuild_through_seq_refuses_between_scoped_and_raw_head",
                "bus::recorded_tests::stranger_m3_operator_op_reconcile_sees_foreign_mail_send",
                "bus::recorded_tests::stranger_op_reconcile_non_witness_log_seq_not_remapped",
                "bus::recorded_tests::stranger_p1_op_reconcile_and_edit_status_leak_raw_seq_and_cut_digest",
                "bus::recorded_tests::fos_zckc7_2_a_repeated_edit_tells_no_more_than_its_status",
                "bus::recorded_tests::fos_hvqp0_1_a_report_is_one_receipt",
                "bus::recorded_tests::stranger_p4_stored_scoped_position_breaks_on_workspace_idem_compact_after_restart",
                "bus::recorded_tests::stranger_scoped_idem_compact_range_refusal_reports_scoped_range",
                "bus::recorded_tests::stranger_scoped_replay_stable_across_restart_and_more_hidden_mail",
                "bus::recorded_tests::stranger_scoped_undo_three_edits_matches_atlas_receipt_and_reconcile",
                "bus::recorded_tests::fos_59697_p1_p2_p3_p5_bob_invariant_after_ann_gets_100_letters",
                "bus::recorded_tests::fos_59697_p1_p5_legacy_mail_ids_and_server_op_names_stay_valid",
                "bus::recorded_tests::fos_59697_p4_workspace_discard_effect_hides_fork_seq_and_approves_one_text",
                "bus::recorded_tests::fos_59697_p6_p7_atlas_rebuild_same_principal_operator_and_wrong_channel_text",
                "bus::recorded_tests::fos_59912_scoped_export_verify_builds_in_memory_and_hides_raw_tamper_seq",
                "bus::recorded_tests::fos_59941_a_doctor_counts_the_work_of_others_only_for_an_operator",
                "bus::recorded_tests::fos_59941_a_foreign_and_an_unknown_approval_get_one_refusal",
                "bus::recorded_tests::fos_59941_an_anchor_of_an_earlier_session_is_unknown_and_not_tampered",
                "bus::recorded_tests::fos_59941_an_export_tells_nothing_of_hidden_work",
                "bus::recorded_tests::fos_59941_doctor_logs_hide_counts_and_paths_from_agents",
                "bus::recorded_tests::fos_59941_the_whole_report_of_the_doctor_comes_over_the_operators_socket",
                "bus::recorded_tests::fos_60212_each_reply_is_the_same_beside_hidden_letters",
                "bus::recorded_tests::fos_60212_nobody_takes_the_place_of_a_request_of_another",
                "bus::recorded_tests::fos_60300_no_request_brings_a_credential_into_the_log",
                "bus::recorded_tests::fos_60361_no_agent_gets_the_digest_of_the_whole_view",
                "bus::recorded_tests::fos_60361_only_a_person_asks_on_the_socket_for_people",
                "bus::recorded_tests::fos_60684_a_refused_edit_leaves_no_digest_of_what_it_held",
                "bus::recorded_tests::fos_60718_a_person_at_a_terminal_repeats_a_vote",
                "bus::recorded_tests::fos_60718_only_a_person_repeats_a_vote",
                "bus::recorded_tests::fos_60684_a_session_on_the_socket_for_people_does_not_count_the_work_of_others",
                "bus::recorded_tests::fos_60474_an_agent_does_not_learn_where_the_log_is_damaged",
                "bus::recorded_tests::fos_rel05_plane_doctor_fails_when_fault_crash_record_lost_or_restart_fails",
                "bus::recorded_tests::fos_59941_doctor_depot_check_follows_scoped_atlas_roots",
                "bus::recorded_tests::fos_59941_doctor_beside_running_service_changes_only_liveness",
                "bus::recorded_tests::fos_59941_doctor_over_oper_sock_has_every_operator_only_field",
                "bus::recorded_tests::fos_60212_position_digests_are_not_an_oracle_for_raw_seq",
                "bus::recorded_tests::fos_lvb12_1_agent_show_identical_beside_hidden_letters_contacts_and_reasons",
                "bus::recorded_tests::fos_lvb12_1_agent_show_session_liveness_ended_expired_and_reregistered",
                "bus::recorded_tests::fos_lvb12_1_agent_show_bounds_leases_and_slots_at_50_with_full_total",
                "bus::recorded_tests::fos_bmkt_doctor_online_faults_scoped_roots_and_agent_report",
                "bus::recorded_tests::fos_bmkt_doctor_uncovered_importer_root_stays_hidden_in_two_worlds",
                "bus::recorded_tests::fos_bmkt_doctor_missing_profile_emits_null_tree_digests",
                "bus::recorded_tests::fos_bmkt_doctor_scoped_depot_counts_only_visible_roots_and_objects",
                "bus::recorded_tests::fos_bmkt_oci_list_and_materialize_hide_importer_roots_from_agents",
                "bus::settle_tests::fos_zckc7_13_lease_acquire_work_bytes_constant_and_open_linear",
                "bus::settle_tests::fos_zckc7_13_no_request_and_no_record_costs_a_whole_view",
                "bus::settle_tests::fos_zckc7_8_each_reply_says_whether_the_change_is_recorded",
                "bus::settle_tests::fos_zckc7_8_the_plane_starts_after_a_crash_inside_any_last_line",
                "bus::settle_tests::busy_depot_store_returns_workspace_busy_not_damage",
                "bus::supervised_exit_tests::fos_zckc7_14_the_input_stays_open_until_the_child_has_ended",
                "bus::supervised_exit_tests::observe_real_worker_terminations",
                "bus::supervised_exit_tests::legacy_main_partition_replaced_by_crash_seal_core_warns_caller",
                "bus::supervised_exit_tests::spontaneous_worker_crash_survives_clean_server_shutdown",
                "bus::supervised_exit_tests::imported_transcripts_hidden_from_strangers_and_visible_to_operator",
                "bus::supervised_exit_tests::mail_visibility_can_read_record_matches_visible_seq_map_for_all_records_and_callers",
                "bus::supervised_exit_tests::scoped_plane_views_hide_foreign_mail_without_number_or_digest_leaks",
                "bus::supervised_exit_tests::stranger_p1_workspace_atlas_foreign_swarm_leaves_seq_gap",
                "bus::supervised_exit_tests::stranger_p2_meta_idempotency_read_probe_hides_other_session_mail",
                "bus::supervised_exit_tests::fos_59582_hidden_swarm_run_withholds_the_certificate_of_its_caller",
                "bus::supervised_exit_tests::fos_59587_1c_rebuild_view_serializes_rebuilt_atlas_once_for_operator",
                "bus::supervised_exit_tests::fos_59587_2a_2b_visibility_table_hides_privileged_and_unknown_records",
                "bus::supervised_exit_tests::fos_59599_bob_repeats_anns_unresolved_mail_send_and_reply",
                "bus::supervised_exit_tests::fos_59599_scope_reply_data_op_reconcile_removes_hidden_intent_and_commit_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_error_removes_hidden_spent_witness_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_error_removes_unprojected_recorded_only_witness_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_fields_removes_hidden_intent_and_commit_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_fields_removes_hidden_restored_witness_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_fields_removes_hidden_spent_witness_seq",
                "bus::supervised_exit_tests::fos_59599_scope_reply_fields_removes_hidden_witness_seq",
                "bus::supervised_exit_tests::fos_59648_crash_list_view_and_open_harvest_remap_head_witness_seq",
                "bus::supervised_exit_tests::fos_59648_foreign_spent_witness_seq_is_omitted_for_stranger",
                "bus::supervised_exit_tests::step9_mail_and_vote_scoping_no_raw_seq_and_importer_split",
                "bus::supervised_exit_tests::fos_60300_hidden_swarm_two_worlds_bob_checkpoint_and_certs_identical",
                "bus::supervised_exit_tests::fos_60300_delegated_principal_hidden_swarm_gap_stays_and_withholds_bob",
                "bus::supervised_exit_tests::fos_60300_hidden_mail_before_open_intent_does_not_shift_gap_seq_or_digest",
                "bus::supervised_exit_tests::fos_60300_oper_sock_serves_read_only_audit_methods_and_refuses_audit_record",
                "bus::supervised_exit_tests::fos_60511_unsettled_witness_withholds_audit_certificates",
                "bus::supervised_exit_tests::fos_60757_other_unsettled_stores_withhold_audit_certificates",
                "bus::supervised_exit_tests::fos_60757_unsettled_witness_withholds_anchors",
                "bus::supervised_exit_tests::fos_60804_two_planes_sync_sync_and_sync_cut_contracts",
                "bus::supervised_exit_tests::unsettled_stores_cover_pending_custody_zones_identity_and_crashes",
                "bus::supervised_exit_tests::workspace_path_refuses_zone_staging_names_across_edit_fork_and_promote",
                "bus::supervised_exit_tests::vault_custody_online_parity_recovery_and_zone_dir_sync",
                "bus::turn::tests::fos_j446s_a_rebuild_that_ends_early_changes_nothing",
                "bus::turn::tests::fos_j446s_a_rebuild_that_has_begun_comes_to_its_end",
                "bus::turn::tests::fos_zckc7_4_a_branch_has_the_files_of_its_turn",
                "bus::turn::tests::fos_zckc7_4_a_deadline_is_a_number_of_milliseconds",
                "bus::turn::tests::fos_zckc7_4_a_request_that_ends_early_has_done_nothing",
                "bus::turn::tests::fos_zckc7_4_every_connection_gets_an_answer",
                "bus::turn::tests::fos_zckc7_4_nobody_waits_for_a_copy",
                "bus::turn::tests::fos_j446s_a_read_only_session_starts_no_copy",
                "bus::turn::tests::fos_zckc7_4_nobody_waits_for_a_reading",
                "bus::turn::tests::fos_zckc7_4_of_two_forks_one_wins",
                "bus::turn::tests::fos_zckc7_4_only_a_client_that_cannot_read_is_gone",
                "bus::turn::tests::fos_zckc7_4_turns_go_in_order_and_are_given_up",
                "bus::turn::tests::fos_zckc7_4_what_is_read_again_is_what_is_there",
                "bus::turn::tests::fos_zckc7_26_broken_after_shutdown_sees_panic_during_drain",
                "bus::turn::tests::fos_zckc7_26_handler_panic_reports_unknown_and_wakes_waiters",
                "bus::turn::tests::fos_zckc7_26_mcp_panic_preserves_op_id_and_recovery_fix",
                "bus::turn::tests::fos_zckc7_26_mcp_service_restart_op_id_matches_op_status",
                "bus::turn::tests::fos_zckc7_26_poisoned_server_gives_typed_refusals_over_both_sockets",
                "bus::turn::tests::fos_zckc7_26_silent_start_does_not_block_unrelated_service_start",
                "bus::turn::tests::fos_zckc7_26_start_and_restart_do_not_share_region_across_claim_gap",
                "bus::turn::tests::fos_zckc7_26_waiting_start_timeout_does_not_overlap_restart_region",
                "bus::turn::tests::fos_59587_3b_nerve_restart_withholds_active_token_when_session_ends_between_turns",
                "config::tests::fos_zckc7_15_a_damaged_record_gives_no_settings",
                "config::tests::fos_zckc7_15_an_old_log_opens_without_its_values",
                "config::tests::behavior_59286_3_unauthorized_non_owner_rollback_refused_on_replay",
                "config::tests::part_d_58896_1_legacy_padded_trial_id_replays_while_new_trial_refuses",
                "config::tests::part_d_cfg_1_duplicate_schema_key_refused_not_silently_replaced",
                "config::tests::part_d_cfg_2_image_trial_freeze_persists_across_restart",
                "config::tests::part_d_cfg_3_unnormalized_names_and_reused_trial_id_refused",
                "config::tests::part_d_cfg_4_wide_u64_never_wraps_negative_and_zero_spend_refused",
                "config::tests::part_d_cfg_5_replay_checks_commit_owner_and_trial_revert_lkg",
                "config::tests::stranger_p3_unauthorized_image_trial_confirmation_revert_and_backwards_seq_refused",
                "config::tests::fos_lvb12_slot_pool_config_validation_ownership_and_rollback",
                "config::tests::refused_trial_evaluation_and_expiry_write_no_record_and_preserve_replay",
                "durable::tests::fos_zckc7_7_a_directory_is_replaced_whole_or_not_at_all",
                "durable::tests::fos_zckc7_7_a_failed_step_is_reported_as_it_is",
                "durable::tests::fos_zckc7_7_a_wrong_or_missing_place_changes_nothing",
                "durable::tests::fos_zckc7_7_names_change_only_here",
                "durable::tests::part_b_replace_dir_syncs_rollback_and_propagates_metadata_errors",
                "durable::tests::part_b_review_1_numeric_seq_not_mtime_and_multi_pid_ambiguous",
                "durable::tests::part_b_review_4_non_directory_entries_stay_untouched",
                "durable::tests::settle_zone_leftovers_reports_failed_discard_without_false_sync_or_clear",
                "durable::tests::reserved_zone_leftover_names_match_parser_and_create_dirs_synced_syncs_existing",
                "json::tests::decodes_utf16_surrogate_pairs_and_rejects_unpaired_and_leading_zeros",
                "json::tests::canonical_serialization_is_a_fixed_point_under_seeded_generation",
                "json::tests::edge_cases_refuse_invalid_inputs_and_enforce_exact_max_depth",
                "methods::tests::fos_zckc7_22_a_wide_integer_has_one_form",
                "methods::tests::fos_zckc7_6_a_tool_says_what_it_takes",
                "methods::tests::fos_zckc7_6_defaults_are_of_their_type",
                "methods::tests::fos_zckc7_6_inner_values_are_checked_too",
                "methods::tests::fos_zckc7_6_only_defined_arguments_arrive",
                "methods::tests::fos_zckc7_6_only_marked_arguments_take_any_text",
                "methods::tests::fos_zckc7_6_the_table_is_sorted_and_whole",
                "methods::tests::as_sent_preserves_invalid_numbers_inside_nested_lists_and_records",
                "methods::tests::lane1_sixth_p3_interfaces_declare_honest_effects_authority_and_dry_run",
                "methods::tests::preview_report_and_replay_fields_preserve_wire_types_on_way_out",
                "reply::tests::fos_zckc7_5_a_name_has_no_room_for_a_sentence",
                "reply::tests::fos_zckc7_5_a_reply_has_its_fields_in_order",
                "reply::tests::fos_zckc7_5_a_text_says_who_wrote_it",
                "reply::tests::fos_zckc7_5_each_path_of_a_conflict_has_its_own_writer",
                "reply::tests::fos_zckc7_5_every_code_has_one_class_and_every_class_one_exit_code",
                "reply::tests::fos_zckc7_5_only_an_unknown_outcome_names_the_status_query",
                "reply::tests::began_preserves_warnings_commands_evidence_and_is_idempotent",
                "reply::tests::mark_texts_and_text_in_enforce_fos_inv_38_on_arrays_actors_and_forged_marks",
                "reply::tests::name_status_query_rejects_empty_principal_and_unsafe_operation",
                "reply::tests::repair_only_emits_commands_that_exist_in_fos",
                "reply::tests::unknown_outcome_and_contradictory_replies_never_exit_zero_or_hide_unknown",
                "reply::tests::fos_60361_no_refusal_and_no_warning_says_where_a_log_is_damaged",
                "reply::tests::fos_9is0m_1_session_clock_behind_is_unavailable_and_retryable",
                "reply::tests::fos_u8ad_a_letter_from_an_archive_says_so_in_each_of_its_texts",
                "secrets::tests::fos_phl4l_1_a_stop_leaves_the_old_or_the_new_passphrase",
                "secrets::tests::fos_phl4l_1_the_public_passphrase_only_gives_way_to_another",
                "secrets::tests::fos_phl4l_2_a_change_that_may_be_recorded_stops_the_vault",
                "secrets::tests::fos_phl4l_2_a_failed_step_keeps_the_old_state_or_is_done_later",
                "secrets::tests::fos_phl4l_2_a_failed_step_of_an_unlock_loses_nothing",
                "secrets::tests::fos_phl4l_2_a_profile_from_before_opens",
                "secrets::tests::fos_phl4l_2_a_stop_at_any_point_leaves_the_old_or_the_new_state",
                "secrets::tests::fos_phl4l_2_a_workspace_does_not_wait_for_the_file",
                "secrets::tests::fos_phl4l_2_only_the_file_of_the_last_change_opens",
                "secrets::tests::vault_byte_verdict_reseal_boot_profile_and_orphan_sync",
                "secrets::tests::vault_custody_fault_preservation_recovery_and_reseal_checks",
                "session::tests::fos_9is0m_1_a_name_has_one_session_and_a_retry_gets_the_same",
                "session::tests::fos_9is0m_1_a_reviewer_comes_from_somewhere_else",
                "session::tests::fos_9is0m_1_a_secret_is_recognized_anywhere",
                "session::tests::fos_9is0m_1_a_session_ends_with_the_one_that_started_it",
                "session::tests::fos_9is0m_1_only_a_live_session_of_that_name_is_a_caller",
                "session::tests::fos_j446s_the_log_keeps_the_limit_of_a_session",
                "session::tests::fos_9is0m_1_a_number_that_was_used_again_is_no_parent",
                "session::tests::fos_9is0m_1_the_system_says_what_started_a_process",
                "session::tests::fos_9is0m_1_backward_clock_and_tampered_records_do_not_revive_sessions",
                "session::tests::fos_9is0m_1_clock_jump_ahead_and_correction_does_not_lock_out_new_sessions",
                "session::tests::fos_9is0m_1_later_log_time_ends_expired_session_across_backward_clock",
                "session::tests::fos_9is0m_1_legacy_reused_self_spawner_opens_without_cycle_or_longer_life",
                "session::tests::fos_9is0m_1_main_clock_setback_child_session_opens_without_rights",
                "session::tests::fos_9is0m_1_replay_20000_sessions_and_20000_challenges_is_linear_in_steps",
                "session::tests::stranger_p3_damaged_spawner_channel_digest_and_backwards_seq_refused",
                "session::tests::fos_s37n_session_renew_rules_and_forged_log_refusals",
                "session::tests::fos_9is0m_1_held_by_keeps_name_before_start_for_self_and_child",
                "shadow::tests::fos_lfrzt_1_a_correct_plane_agrees_and_each_seeded_fault_is_found",
                "shadow::tests::fos_lfrzt_1_a_gap_is_seen_and_pauses_the_clock",
                "shadow::tests::fos_lfrzt_1_looking_every_day_does_not_break_the_rule",
                "shadow::tests::fos_lfrzt_1_the_longer_of_two_requests_can_be_released",
                "shadow::tests::fos_lfrzt_1_the_rule_needs_these_numbers",
                "shadow::tests::fos_lfrzt_1_the_rule_of_the_service_is_fnmatch",
                "shadow::tests::fos_lfrzt_1_times_and_decimals_of_others_are_read",
                "shadow::tests::fos_lfrzt_2_a_comparison_that_sees_nothing_is_no_agreement",
                "shadow::tests::fos_lfrzt_2_archive_reads_exact_id_json_filenames_only",
                "shadow::tests::fos_lfrzt_2_damaged_recording_is_named_in_the_error",
                "shadow::tests::fos_lfrzt_2_disjoint_conflict_in_plane_is_not_hidden_as_subtree",
                "shadow::tests::fos_lfrzt_2_disk_full_in_plane_ends_as_did_not_run_not_disagreement",
                "shadow::tests::fos_lfrzt_2_dropped_lock_frees_even_with_cloned_descriptor",
                "shadow::tests::fos_lfrzt_2_each_day_that_is_over_is_recorded_once",
                "shadow::tests::fos_lfrzt_2_evidence_and_rate_below_use_logarithms_without_overflow",
                "shadow::tests::fos_lfrzt_2_it_stops_itself_and_loses_no_day",
                "shadow::tests::fos_lfrzt_2_live_planes_are_counted_separately_from_saved_profile_disk",
                "shadow::tests::fos_lfrzt_2_load_and_free_disk_stop_before_start_and_mid_work",
                "shadow::tests::fos_lfrzt_2_not_explained_has_separate_room_from_theirs_in_details",
                "shadow::tests::fos_lfrzt_2_partial_recording_names_file_and_gives_actionable_error",
                "shadow::tests::fos_lfrzt_2_planted_wrong_plane_answering_io_error_never_reaches_agreement",
                "shadow::tests::fos_lfrzt_2_planted_wrong_plane_from_day_one_never_reaches_agreement",
                "shadow::tests::fos_lfrzt_2_planted_wrong_plane_refusing_neighbor_src2_never_reaches_agreement",
                "shadow::tests::fos_lfrzt_2_pre_start_disagreement_counts_once_on_first_day_and_after_gap",
                "shadow::tests::fos_lfrzt_2_priority_is_reported_start_and_end_and_only_cpus_and_memory_refuse",
                "shadow::tests::fos_lfrzt_2_renewal_asked_after_the_end_is_order_unknown",
                "shadow::tests::fos_lfrzt_2_renewal_asked_after_the_release_is_order_unknown",
                "shadow::tests::fos_lfrzt_2_renewal_in_expiry_millisecond_follows_service_record",
                "shadow::tests::fos_lfrzt_2_renewals_follow_service_chain_order_and_mark_unorderable_pair_apart",
                "shadow::tests::fos_lfrzt_2_report_includes_compared_refusals_renewals_and_releases",
                "shadow::tests::fos_lfrzt_2_same_microsecond_release_sorts_after_grant_and_reversed_clock_is_order_unknown",
                "shadow::tests::fos_lfrzt_2_the_host_is_read_as_it_says",
                "shadow::tests::fos_lfrzt_2_watch_measures_planes_only_when_due",
                "shadow::tests::shadow_record_counts_a_transcript_fifo_without_blocking",
                "shadow::tests::shadow_record_refuses_a_file_swapped_for_a_fifo_without_blocking",
                "witness::settle_tests::fos_im684_mmr_failed_publication_fences_the_writer_until_reopen",
                "witness::settle_tests::fos_zckc7_8_a_log_goes_on_after_each_step_fails",
                "witness::settle_tests::part_58993_wide_u64_fields_never_wrap_negative",
                "witness::settle_tests::part_c_58875_mmr_torn_tail_reopen_rewrites_and_syncs_last_line",
                "witness::settle_tests::part_c_append_after_failed_sync_rewrites_and_syncs_previous_last_line",
                "witness::settle_tests::stranger_p2_mmr_failed_slot_sync_reopen_must_resync_active_slot",
                "witness::settle_tests::stranger_p2_mmr_genesis_init_crash_must_not_brick_empty_log",
                "witness::settle_tests::fos_59528_check_profile_socket_paths_exact_and_one_over",
                "witness::settle_tests::fos_59528_short_test_dir_ignores_long_tmpdir_and_tag",
                "witness::settle_tests::fos_59907_server_op_ids_are_random_32hex_unique_and_not_ordinal_hashes",
                "witness::settle_tests::fos_s37n_session_op_ids_are_single_use_while_legacy_duplicates_remain_readable",
                "witness::settle_tests::fos_sta01_post_open_witness_and_sidecar_opens_refuse_symlinks_and_fifos",
                "anchors::tests::fos_c42v_crash_between_intent_and_commit_reserves_allowance_across_restore",
                "anchors::tests::fos_c42v_unresolved_allowance_names_pending_op_and_settles_on_replay",
                "anchors::tests::lane1_sixth_p2_allowance_ledger_to_json_preserves_wide_u64",
                "anchors::tests::fos_60757_unsettled_witness_yields_unknown_anchor_outcomes",
                "approvals::tests::fos_zckc7_3_clock_jump_ahead_and_correction_does_not_lock_out_new_approvals",
                "approvals::tests::fos_zckc7_3_earlier_reissue_clears_votes_from_future_clock_jump",
                "approvals::tests::fos_zckc7_3_invalid_spend_and_return_records_are_refused_on_replay",
                "approvals::tests::fos_zckc7_3_later_log_time_ends_expired_approval_across_backward_clock",
                "approvals::tests::fos_zckc7_3_legacy_spends_before_effect_and_proposer_rules_still_open",
                "approvals::tests::fos_zckc7_3_main_inclusive_boundary_and_clock_setback_logs_open_without_granting_rights",
                "approvals::tests::fos_zckc7_3_replay_20000_challenges_and_20000_sessions_is_linear_in_steps",
                "approvals::tests::refused_vote_with_wrong_admitted_count_never_mutates_broker",
                "approvals::tests::stranger_p3_refused_vote_must_never_mutate_broker_or_grant_approval",
                "approvals::tests::stranger_p4_wide_u64_approval_timestamps_must_not_wrap_negative_or_brick_replay",
                "crash::unsettled_sync_tests::fos_644h7_out_of_order_257_harvests_keep_exact_harvested_set",
                "crash::unsettled_sync_tests::fos_644h7_unnumbered_evictions_do_not_starve_numbered_prefixes_and_full_table_uses_dedicated_error",
                "crash::unsettled_sync_tests::unsettled_sync_dir_must_not_desync_memory_from_disk",
                "crash::unsettled_sync_tests::behavior_59286_2_evicted_padded_and_unpadded_crash_ids_stay_distinct",
                "crash::unsettled_sync_tests::stranger_p4_wide_u64_region_and_seq_must_not_wrap_negative_in_crash_view",
                "bus::deadlock_audit_tests::audit_59140_1_trickle_reader_bounded_on_shutdown_and_limit",
                "bus::deadlock_audit_tests::audit_59140_2_shutdown_finishes_promptly_after_unlinking_oper_sock",
                "bus::deadlock_audit_tests::audit_59140_3_oci_import_does_not_deadlock_on_toctou_fifo_or_follow_symlink",
                "bus::deadlock_audit_tests::audit_59140_4_full_queue_refuses_excess_and_keeps_operator_slots",
                "bus::deadlock_audit_tests::audit_59140_8_committed_oversized_reply_says_complete_on_nerve_and_mcp",
                "bus::deadlock_audit_tests::audit_59242_idle_listeners_do_not_poll_on_linux",
                "bus::deadlock_audit_tests::p1_dropping_server_without_shutdown_releases_lock_and_stops_listeners",
                "bus::deadlock_audit_tests::p1_handler_panic_poisons_state_and_reports_cleanly_across_surfaces",
                "bus::deadlock_audit_tests::p1_shutdown_does_not_stall_on_non_reading_nerve_client",
                "bus::deadlock_audit_tests::p1_shutdown_half_line_clients_sigterm_ignoring_worker_and_double_teardown",
                "bus::deadlock_audit_tests::depot_cancel_publish_after_failed_publish_root_respects_250ms_bound",
                "bus::deadlock_audit_tests::roundtrip_unix_trickling_peer_hits_total_deadline",
                "bus::deadlock_audit_tests::fos_oci_import_refuses_overlapping_roots_and_profile_relative_paths",
                "bus::deadlock_audit_tests::fos_oci_materialize_locks_zones_before_existing_check_and_intent",
                "bus::deadlock_audit_tests::fos_depot_publish_and_oci_import_busy_store_leaves_no_pin_or_open_op",
                "bus::mcp::tests::audit_59140_5_cancel_during_queue_to_in_flight_transition_is_not_lost",
                "bus::mcp::tests::audit_59140_6_bridge_handshake_honors_deadline_cancel_and_gone",
                "bus::mcp::tests::audit_59140_7_barrier_ping_error_on_shutdown_keeps_cancel_clean",
                "bus::mcp::tests::audit_59245_real_mcp_stdio_pipes_eof_delivers_last_reply_and_runs_to_deadline",
                "bus::mcp::tests::audit_59264_busy_null_id_reaches_stdio_client_without_closing_bridge",
                "bus::mcp::tests::fos_du69l_1_bridge_negotiates_and_replays_negotiated_version",
                "bus::mcp::tests::fos_du69l_1_journal_uri_percent_encodes_principal_canonically",
                "bus::mcp::tests::fos_du69l_1_modern_stateless_without_discovery_socket_and_bridge",
                "bus::mcp::tests::fos_du69l_1_resources_capabilities_list_and_read_match_methods",
                "bus::mcp::tests::fos_du69l_1_resources_enforce_session_scope_and_end",
                "bus::mcp::tests::fos_du69l_1_socket_version_table_and_dialect_isolation",
                "bus::mcp::tests::fos_vcejd_bridge_queue_bounds_waiting_lines_under_flood",
                "bus::mcp::tests::fos_vcejd_inbox_bounds_waiting_lines_under_flood",
                "bus::mcp::tests::fos_vcejd_mid_intent_restart_and_direct_mcp_cancel",
                "bus::mcp::tests::fos_vcejd_planted_mistakes_turn_table_red",
                "bus::mcp::tests::fos_vcejd_request_as_rejects_mismatched_reply_id",
                "bus::mcp::tests::fos_vcejd_transport_loss_and_cancel_table",
                "bus::mcp::tests::p1_bridge_cancel_write_does_not_hold_shared_lock",
                "bus::mcp::tests::p1_shutdown_does_not_stall_on_non_reading_mcp_client",
                "bus::mcp::tests::audit_59338_mcp_2026_07_28_conformance_rules",
                "bus::mcp::tests::fos_59587_3a_modern_mcp_restart_finishes_when_session_ends_between_turns",
                "bus::mcp::tests::fos_du69l_1_part_c_stateless_identity_unknown_tool_and_init_ping",
                "bus::mcp::tests::mcp_opened_trickling_peer_hits_total_deadline",
                "bus::mcp::tests::serve_stdio_ends_after_its_reader_thread_panics",
                "bus::mcp::tests::bridge_cancel_of_versionless_pre_init_request_uses_session_new_barrier_ping",
                "bus::mcp::tests::fos_lvb12_1_ack_and_mark_read_have_distinct_real_effects_on_bob",
                "bus::mcp::tests::fos_lvb12_1_compat_alias_hides_from_stranger_everything_native_hides",
                "bus::mcp::tests::fos_lvb12_1_compat_alias_refuses_unhonourable_arguments_by_name",
                "bus::mcp::tests::fos_lvb12_1_every_compat_alias_runs_native_or_refuses_unsupported_over_mcp_sock",
                "bus::mcp::tests::fos_j446s_a_read_only_session_sees_and_calls_only_reads_over_mcp_sock",
                "bus::mcp::tests::fos_lvb12_1_paths_globs_empty_rest_non_strings_and_default_ttl",
                "bus::mcp::tests::fos_lvb12_1_legacy_required_args_accepted_and_mismatches_refused_blindly",
                "bus::mcp::tests::fos_lvb12_1_universal_args_invalid_op_id_and_catalogue_invoke_parity",
                "bus::mcp::tests::bridge_opening_stays_bounded_and_drops_initialize_deadline_on_reconnect",
                "bus::mcp::tests::bridge_treats_only_served_stateless_versions_as_modern",
                "bus::mcp::tests::modern_request_without_client_capabilities_returns_32602_even_when_busy",
                "bus::mcp::tests::fos_lvb12_contact_compat_aliases_enforce_policy_and_refusals_over_mcp_sock",
                "bus::mcp::tests::fos_s37n_session_renew_over_mcp_socket_writes_record_and_clamps",
                "bus::mcp::tests::fos_lvb12_build_slot_compat_aliases_refusals_and_defaults",
                "bus::mcp::tests::fos_lvb12_1_whois_over_mcp_matches_native_and_refuses_each_unhonourable_arg",
                "bus::mcp::tests::mcp_inbox_bounds_invalid_utf8_flood_while_waiting",
                "bus::mcp::tests::mcp_stdio_bridge_clamps_out_of_range_deadlines_without_overflow",
                "bus::mcp::tests::mcp_reply_from_bounded_preserves_pipelined_replies_on_reused_bufreader",
                "bus::mcp::tests::fos_du69l_1_a_thread_resource_begins_with_the_letter_in_its_address",
                "bus::mcp::tests::fos_jaz_what_a_session_may_not_do_is_gone_from_list_search_and_every_call",
                "graph::tests::cycles_dangling_edges_overwrites_and_restart_order_stay_consistent",
                "graph::tests::snapshot_restart_preserves_cut_generation_and_scoped_generations",
                "graph::tests::sta09_integrated_preserves_attempt_above_i64_max",
                "graph::tests::behavior_59286_4_snapshot_refuses_scope_generation_below_replayed_entries",
                "graph::tests::stranger_p4_snapshot_refuses_scope_generation_exceeding_cut_generation",
                "tests::hst02_integrated_preserves_attempt_above_i64_max",
                "workflow::tests::compare_refuses_unreadable_and_fifo_instead_of_reporting_empty",
                "workflow::tests::fifo_and_symlink_refused_without_hanging_in_promote",
                "workflow::tests::fifo_and_symlink_refused_without_hanging_in_undo",
                "workflow::tests::read_file_skips_fifo_and_symlink_without_hanging",
                "workflow::tests::workspace_undo_marks_restored_paths_as_untrusted",
                "workflow::tests::fos_fz7l_a_place_covers_itself_and_what_is_below",
                "workflow::tests::fos_cn2z0_swarm_steps_releases_lease_when_step_edit_fails",
                "agent_plane::stranger_tests::stranger_p4_wide_u64_budget_must_not_break_capsule_assembly",
                "confinement::tests::behavior_59286_1_active_grant_for_a_refuses_send_to_allowed_b",
                "confinement::tests::fos_bx8n_broker_ending_after_admission_lowers_posture",
                "confinement::tests::fos_bx8n_clock_monotonic_and_unknown_hidden_feature_degrade_and_refuse_forgery",
                "confinement::tests::fos_bx8n_no_broker_lowers_posture_and_refuses_admission",
                "confinement::tests::fos_bx8n_present_but_disabled_feature_lowers_posture",
                "confinement::tests::fos_bx8n_unreadable_probe_is_unknown_and_lowers_posture",
                "confinement::tests::fos_bx8n_unverified_workers_stays_unknown_even_when_userns_disabled",
                "confinement::tests::part_58882_c1_slow_or_trickling_client_never_blocks_broker_or_peer",
                "confinement::tests::part_58882_c2_broker_lock_not_held_over_tcp_and_receipt_tracks_sent_answer_unknown",
                "confinement::tests::part_58882_c3_broker_sock_uses_private_staging_dir_mode_0600",
                "confinement::tests::part_58882_c4_drop_tears_down_broker_and_peer_cleanly",
                "confinement::tests::part_c_inherited_seccomp_and_mnt_ns_alone_are_not_applied",
                "confinement::tests::stranger_p1_broker_probe_timeout_and_garbage_reply_must_be_unknown",
                "confinement::tests::stranger_p1_unexpected_proc_values_must_be_unknown_never_applied",
                "confinement::tests::call_broker_unix_preserves_socket_path_too_long",
                "confinement::tests::send_tcp_frame_zero_timeout_times_out_instead_of_invalid_time_limit",
                "confinement::tests::egress_broker_commit_before_send_rechecks_destination_anchor_and_grant_scope",
                "confinement::tests::read_bounded_line_buf_preserves_bytes_after_first_newline_on_reused_bufreader",
                "doctor::tests::fos_rel05_missing_profile_root_returns_did_not_run",
                "doctor::tests::fos_rel05_observed_writes_rises_on_real_tree_write_without_negative_control",
                "doctor::tests::fos_rel05_observed_writes_rises_on_same_bytes_atomic_replace",
                "doctor::tests::part_58882_d1_missing_depot_is_did_not_run_yet_profile_healthy_and_stray_entries_fail",
                "doctor::tests::part_58882_d2_fifo_and_dir_never_hang_or_abort_doctor",
                "doctor::tests::part_58882_d3_unreadable_entries_yield_did_not_run_not_abort",
                "doctor::tests::part_58882_d4_corrupt_atlas_view_caught_even_when_projection_json_valid",
                "doctor::tests::part_58882_d5_surfaces_atlas_rebuild_error_and_marks_empty_witness_explicitly",
                "doctor::tests::part_58882_d6_profile_root_symlink_matches_plane_policy",
                "doctor::tests::part_58974_depotd_crash_temp_file_not_reported_as_corrupt_and_wide_attempt_not_negative",
                "doctor::tests::stranger_p1_non_utf8_depot_entry_and_tampered_projection_applied_seq_must_fail",
                "doctor::tests::fos_bmkt_doctor_replay_and_projection_whole_table",
                "doctor::tests::fos_bmkt_doctor_other_stores_offline_table",
                "doctor::tests::fos_bmkt_doctor_published_roots_offline_table",
                "doctor::tests::fos_3yqs_observed_reads_counts_snapshots_not_existence_probes",
                "doctor::tests::fos_bmkt_doctor_vault_store_parity",
                "doctor::tests::fos_bmkt_doctor_identity_store_parity",
                "doctor::tests::fos_bmkt_doctor_depot_store_parity",
                "doctor::tests::fos_bmkt_doctor_unreadable_roots_log_yields_did_not_run",
                "doctor::tests::fos_bmkt_doctor_mmr_sidecars_parity",
                "doctor::tests::fos_bmkt_doctor_crash_store_parity",
                "doctor::tests::fos_bmkt_doctor_depot_journals_deleted_or_cut_back_parity",
                "doctor::tests::fos_bmkt_doctor_vault_pending_with_nothing_recorded_parity",
                "identity::part_d_tests::part_d_58896_1_legacy_padded_names_replay_and_work_while_new_writes_refuse",
                "identity::part_d_tests::part_d_58896_2_refusal_detail_bounds_60kib_caller_input_at_char_boundary",
                "identity::part_d_tests::part_d_id_1_wide_u64_epoch_and_attempt_never_wrap_negative",
                "identity::part_d_tests::part_d_id_2_damaged_epoch_and_optional_fields_fail_closed_on_replay",
                "identity::part_d_tests::part_d_id_3_unnormalized_names_and_nul_refusal_poisoning",
                "identity::part_d_tests::part_d_id_4_duplicate_session_id_never_silently_overwrites",
                "identity::part_d_tests::part_d_id_5_unsettled_log_blocks_verify_and_describe_session",
                "identity::part_d_tests::part_d_id_6_security_refusals_are_recorded_in_witness",
                "identity::part_d_tests::stranger_p3_replay_must_refuse_wrong_kind_and_wrong_principal",
                "migration::tests::fos_u8ad_batched_import_power_cut_mid_line_recovers_and_completes",
                "migration::tests::fos_u8ad_bcc_hidden_from_other_recipients_across_mail_and_workspace_atlas",
                "migration::tests::fos_u8ad_compat_alias_targets_checked_against_live_method_table",
                "migration::tests::fos_u8ad_conflicts_refusals_dry_run_mid_read_change_and_legacy_log_compat",
                "migration::tests::fos_u8ad_dates_after_checks_snapshot_timestamp_and_lock_message",
                "migration::tests::fos_u8ad_dry_run_names_up_to_20_changed_letters_and_total_count",
                "migration::tests::fos_u8ad_dry_run_preflights_replay_and_matches_real_run_refusal",
                "migration::tests::fos_u8ad_fifo_symlink_and_dir_named_md_finish_within_two_seconds",
                "migration::tests::fos_u8ad_foreign_sender_matching_plane_principal_does_not_impersonate_them",
                "migration::tests::fos_u8ad_imports_real_archive_shapes_and_skips_threads_dir",
                "migration::tests::fos_u8ad_killed_after_each_of_first_ten_records_resumes_identically",
                "migration::tests::fos_u8ad_live_inbox_unchanged_after_1000_old_letters_and_server_refused",
                "migration::tests::fos_u8ad_mid_import_error_reports_progress_and_second_run_heals_missing_view",
                "migration::tests::fos_u8ad_refuses_colliding_op_id_before_appending_witness",
                "migration::tests::fos_u8ad_replay_refuses_empty_recipient_extra_origin_keys_negative_id_and_impossible_dates",
                "migration::tests::fos_u8ad_replay_refuses_imported_origin_from_non_system_principal",
                "migration::tests::fos_u8ad_replay_refuses_mixed_import_id_and_origin_forms",
                "migration::tests::fos_u8ad_second_run_writes_nothing_and_archive_is_untouched",
                "migration::tests::fos_u8ad_several_ids_resolved_by_filename_and_counted_in_report",
                "migration::tests::fos_u8ad_source_symlink_resolved_once_and_strict_frontmatter_floats",
                "migration::tests::fos_u8ad_transcript_batched_power_cut_mid_error_and_view_heal",
                "migration::tests::fos_u8ad_transcript_growing_live_file_chains_previous_and_changed_beginning_refuses",
                "migration::tests::fos_u8ad_transcript_import_claude_and_codex_no_text_and_idempotent_second_run",
                "migration::tests::fos_u8ad_transcript_import_is_independent_of_source_folder_order",
                "migration::tests::fos_u8ad_transcript_limits_line_length_depth_and_id_lengths",
                "migration::tests::fos_u8ad_transcript_walk_refusals_forged_principal_and_seeded_mistakes",
                "migration::tests::fos_u8ad_two_importers_at_once_both_orders_and_preflight_replay_guard",
                "migration::tests::fos_u8ad_unexpected_paths_non_utf8_and_symlinks_are_counted_and_refused",
                "migration::tests::fos_u8ad_unfinished_last_line_reported_and_complete_last_line_counted",
                "migration::tests::stranger_audit_p1_claude_conflicting_session_id_and_agent_id_silently_overwritten",
                "migration::tests::stranger_audit_p1_mail_parse_foreign_turns_corrupt_thread_id_into_null",
                "migration::tests::stranger_audit_p1_transcript_last_line_without_newline_silently_dropped",
                "migration::tests::stranger_audit_p2_parent_dir_swapped_to_symlink_follows_link_out_of_source",
                "migration::tests::stranger_audit_p2_transcript_shrunk_in_place_during_read_silently_accepted",
                "migration::tests::stranger_audit_p3_concurrent_transcript_importers_on_new_profile_brick_reopen",
                "migration::tests::stranger_audit_p3_second_run_on_unchanged_two_snapshot_transcript_source_conflicts",
                "migration::tests::stranger_audit_p4_one_mb_session_id_and_agent_id_silently_dropped",
                "migration::tests::stranger_audit_p5_stranger_sees_imported_bcc_and_transcripts_via_workspace_atlas",
                "migration::tests::stranger_audit_sound_controls_verified",
                "migration::tests::fos_u8ad_lock_order_existing_profile_without_server_lock_returns_server_running",
                "migration::tests::fos_u8ad_replay_refuses_tampered_imported_mail_top_keys_id_and_origin_values",
                "migration::tests::fos_u8ad_swapped_source_root_symlink_refused_for_transcripts_and_mail",
                "migration::tests::fos_u8ad_transcript_in_run_conflict_on_new_profile_creates_nothing",
                "migration::tests::fos_u8ad_transcript_single_open_reverse_order_and_live_growth_no_false_conflict",
                "migration::tests::fos_u8ad_transcript_strict_ids_duplicate_keys_and_all_timestamps_refused",
                "migration::tests::importer_on_profile_without_server_lock_inverts_stores_and_server_lock_order",
                "migration::tests::fos_lvb12_1_old_lease_and_search_arguments_keep_their_meaning_or_are_refused",
                "migration::tests::fos_lvb12_contact_compat_aliases_translate_and_refuse_unhonourable_args_by_name",
                "migration::tests::fos_lvb12_1_whois_compat_arg_translation_and_refusals",
                "migration::tests::empty_write_rerun_heals_same_seq_tampered_view_and_keeps_valid_legacy_view",
                "atlas::tests::fos_59587_2c_importer_filtered_from_scoped_atlas_and_transcript_import_operator_only",
                "atlas::tests::legacy_seven_field_view_matches_hand_built_bytes_anchors_exports_doctor_and_extension_deltas",
                "atlas::tests::mailbox_commit_controls_refuse_missing_and_foreign_letters_on_whole_and_scoped_logs",
                "atlas::tests::a_request_done_without_operator_follows_what_its_operation_said_before",
                "atlas::tests::a_shortened_copy_keeps_an_open_request_whose_digest_was_taken_away",
                "mail::tests::fos_59373_1_default_reply_subject_multibyte_never_panics_and_plane_serves_others",
                "mail::tests::fos_59373_2_keyed_mail_reply_is_session_scoped_and_withholds_legacy_key",
                "mail::tests::fos_59373_3_imported_archive_mail_never_enters_live_mailbox",
                "mail::tests::fos_59373_4_failed_body_write_leaves_no_intent_and_retry_succeeds",
                "mail::tests::fos_59373_open_set_skips_acked_messages_above_first_open",
                "mail::tests::fos_59573_1_1_unlocked_open_does_not_remove_inflight_mail_body",
                "mail::tests::fos_59573_1_2_mail_dir_created_0700_and_tightens_wider_dir",
                "mail::tests::fos_59573_1_3_body_discard_on_syncdir_and_unchanged_kept_on_unsettled",
                "mail::tests::fos_59622_6_large_plain_and_escaped_mailboxes_page_cleanly_over_nerve_and_mcp",
                "mail::tests::fos_59622_6_single_oversized_letter_and_escaped_events_fit_without_endless_loop",
                "mail::tests::fos_lvb12_1_every_cut_between_body_file_sync_and_record_is_whole_or_absent",
                "mail::tests::fos_lvb12_1_exchange_across_restarts_over_nerve_and_mcp",
                "mail::tests::fos_lvb12_1_lost_reply_retries_no_duplicate_message_or_ack_over_nerve_and_mcp",
                "mail::tests::fos_lvb12_1_ten_thousand_messages_paged_counts_steps_linearly",
                "mail::tests::fos_lvb12_1_third_session_view_and_refusals_byte_identical_with_and_without_others_mail",
                "mail::tests::fos_iucp_mail_restart_before_ack_resumes_at_cursor_without_dup_or_loss",
                "mail::tests::fos_lvb12_search_body_only_case_insensitive_acked_and_untrusted",
                "mail::tests::fos_lvb12_search_hides_strangers_and_imported_mail_bit_for_bit",
                "mail::tests::fos_lvb12_search_missing_body_matches_inbox_and_skips_cleanly",
                "mail::tests::fos_lvb12_search_pagination_boundaries_and_validation",
                "mail::tests::fos_lvb12_search_bounds_messages_and_body_bytes_and_finds_oldest",
                "mail::tests::fos_du69l_1_a_thread_is_the_same_whatever_is_hidden_beside_it",
                "mail::tests::fos_du69l_1_a_thread_is_read_page_by_page",
                "mail::tests::fos_du69l_1_a_thread_belongs_to_the_session_that_wrote_in_it",
                "mail::tests::fos_du69l_1_a_thread_with_big_letters_has_an_end",
                "bus::session_lease_tests::fos_iucp_hosted_lease_survives_restart_without_boot_generation_and_expires_cleanly",
                "bus::session_lease_tests::fos_lvb12_keyed_lease_crash_before_commit_never_acts_on_newer_lease",
                "bus::session_lease_tests::fos_lvb12_lease_check_normalization_hierarchy_bounds_and_shared_table",
                "bus::session_lease_tests::fos_lvb12_replayed_lease_acquire_and_renew_report_still_live",
                "bus::session_lease_tests::fos_lvb12_lease_renew_release_lifecycle_monotonic_and_idempotent_after_release",
                "bus::session_lease_tests::fos_rf41_conflict_and_lease_check_never_leak_holder_reason_bytes",
                "bus::session_lease_tests::fos_fz7l_a_second_name_of_a_file_is_no_way_past_its_lease",
                "bus::session_lease_tests::fos_fz7l_of_two_leases_that_come_to_meet_the_older_one_holds",
                "bus::session_lease_tests::fos_fz7l_another_spelling_meets_a_lease_only_where_the_disk_says_so",
                "bus::session_lease_tests::fos_fz7l_a_swarm_run_stops_at_a_lease_on_another_name_of_its_file",
                "bus::session_lease_tests::fos_fz7l_a_leased_name_that_becomes_a_link_stops_nobody_elsewhere",
                "bus::session_lease_tests::fos_fz7l_a_leased_path_that_nobody_can_look_at_stops_new_leases_only",
                "bus::session_lease_tests::fos_fz7l_edit_rechecks_lease_clock_and_holds_profile_lock_until_write",
                "bus::session_lease_tests::fos_fz7l_a_directory_lease_does_not_cover_a_hard_link_outside_it",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_whole_flow_with_two_agents_and_person",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_refuses_former_holder_everywhere_and_tells_who_without_reason",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_advances_fence_token_same_below_above_across_restart_and_rebuild",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_approval_for_one_lease_never_ends_newer_or_ended_lease",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_repeated_key_gives_same_receipt_and_ends_no_newer_lease",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_refused_witness_record_leaves_lease_alone",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_two_worlds_third_agent_learns_nothing_beyond_lease_check",
                "bus::session_lease_tests::fos_lvb12_lease_revoke_forged_events_refused_on_replay",
                "bus::session_lease_tests::fos_lvb12_an_agents_export_verifies_after_a_foreign_revoke",
                "bus::session_lease_tests::fos_s37n_session_renew_lifecycle_clamping_throttling_auth_and_restart",
                "bus::session_lease_tests::fos_s37n_session_renew_clock_behind_proven_log_warns_and_writes_nothing",
                "bus::session_lease_tests::fos_s37n_forged_session_renew_in_witness_log_is_refused_on_reopen",
                "bus::session_lease_tests::fos_9is0m_1_clock_step_back_before_start_blocks_hijack_and_allows_end",
                "bus::session_lease_tests::fos_fz7l_lease_renew_refuses_symlink_while_lease_release_still_works",
                "bus::session_lease_tests::fos_9is0m_1_clock_behind_owner_child_person_stranger_and_restart",
                "bus::session_lease_tests::fos_s37n_session_renew_and_end_op_id_conflict_repeat_reconcile_and_legacy_log",
                "bus::session_lease_tests::fos_s37n_approval_expired_before_session_renew_does_not_revive_on_clock_step_back",
                "bus::session_lease_tests::fos_s37n_approved_read_under_a_used_op_id_spends_nothing",
                "bus::session_lease_tests::fos_lvb12_a_strangers_export_is_the_same_whatever_the_reason_and_the_approval_are_called",
                "bus::session_lease_tests::fos_lvb12_a_path_lease_ends_with_its_session_and_with_the_one_that_started_it",
                "bus::session_lease_tests::fos_lvb12_no_call_moves_a_lease_past_the_end_of_its_session",
                "bus::session_lease_tests::fos_lvb12_a_lease_without_a_session_stays_until_a_session_renews_it",
                "bus::session_lease_tests::fos_lvb12_a_lease_from_either_socket_ends_with_the_session_of_its_caller",
                "bus::slot_tests::fos_lvb12_real_socket_operator_approves_pool_config_and_enforces_capacity",
                "bus::slot_tests::fos_lvb12_slot_unknown_pool_zero_cap_shrink_rollback_and_single_per_session",
                "bus::slot_tests::fos_lvb12_slot_restart_unresolved_intent_and_monotonic_numbers",
                "bus::slot_tests::fos_lvb12_slot_idempotency_replay_and_still_live",
                "bus::slot_tests::fos_lvb12_slot_wrong_holder_not_held_ttl_expiry_and_session_lifetime",
                "bus::slot_tests::fos_lvb12_slot_replay_still_live_requires_caller_ownership_and_atlas_query_includes_slots",
                "bus::slot_tests::fos_lvb12_session_end_warns_when_slot_expire_write_fails",
                "bus::slot_tests::fos_lvb12_unknown_session_grant_in_witness_is_never_live_on_server",
                "bus::slot_tests::fos_lvb12_slot_acquire_and_renew_refuse_expiry_beyond_i64_max",
                "bus::slot_tests::fos_lvb12_clock_set_back_before_session_issued_does_not_expire_slot",
                "bus::slot_tests::fos_lvb12_config_rollback_effect_preview_and_approval_name_removed_settings",
                "bus::slot_tests::fos_lvb12_slot_capped_at_session_end_rechecked_under_lock_and_system_refused",
                "bus::slot_tests::fos_lvb12_1_agent_show_beside_a_person_and_with_the_clock_set_back",
                "bus::slot_tests::scoped_public_records_strip_foreign_request_keys_match_peer_digests_and_verify_export",
                "bus::slot_tests::every_agent_and_stranger_can_export_and_capture_after_every_record_kind",
                "bus::slot_tests::scoped_export_matches_scoped_atlas_query_view_and_digest_with_own_contacts",
                "bus::slot_tests::scoped_atlas_rebuild_matched_live_cut_ignores_hidden_drift_and_catches_visible_drift",
                "bus::slot_tests::preview_report_dry_run_null_trial_eval_and_restart_known_token",
                "bus::slot_tests::cut_digest_recipe_matches_raw_socket_wire_bytes_above_2_pow_53",
                "bus::slot_tests::scoped_atlas_rebuild_indistinguishable_across_hidden_records_and_save_failures",
                "bus::slot_tests::scoped_atlas_rebuild_catches_drift_in_every_hashed_table_and_visible_count",
                "contacts::tests::fos_lvb12_contact_policy_full_matrix_send_and_reply",
                "contacts::tests::fos_lvb12_contact_refusal_writes_zero_bodies_and_zero_witness_records",
                "contacts::tests::fos_lvb12_uniform_contact_blocked_bytes_across_policies_and_unknown_principals",
                "contacts::tests::fos_lvb12_concurrent_send_and_policy_change_serialized_in_witness",
                "contacts::tests::fos_lvb12_contact_state_and_idempotency_survive_restarts",
                "contacts::tests::fos_lvb12_contact_request_respond_bounds_and_list_pagination",
                "contacts::tests::fos_lvb12_contact_list_byte_budget_truncation_and_oversized_fallback",
                "contacts::tests::fos_lvb12_third_principal_two_world_isolation",
                "contacts::tests::fos_lvb12_contact_table_identical_after_restart_and_atlas_rebuild",
                "contacts::tests::fos_lvb12_keyed_replay_with_concurrent_log_write_skips_request_done_and_reopens",
                "contacts::tests::fos_lvb12_contact_store_check_take_no_swallow_and_atomic_atlas_apply",
                "contacts::tests::fos_lvb12_mail_send_and_reply_repetition_writes_nothing_or_original_op_ack_once",
                "slots::tests::fos_lvb12_slot_table_rejects_damaged_witness_records",
                "slots::tests::fos_lvb12_unknown_session_slot_grant_is_never_live",
                "slots::tests::fos_lvb12_clock_before_session_issued_does_not_emit_slot_expire",
                "bus::plane_hardening_tests::refused_config_trial_eval_leaves_witness_replayable",
                "bus::plane_hardening_tests::identity_auth_derives_local_console_transport_from_socket",
                "bus::plane_hardening_tests::a_due_but_frozen_trial_revert_waits_and_everything_else_goes_on",
                "bus::plane_hardening_tests::a_budget_for_another_agent_needs_a_vote_for_exactly_that",
                "bus::plane_hardening_tests::workspace_undo_approval_names_overridden_leases",
            ],
            "hosted-plane-main": [
                "tests::workspace_serve_stopped_event_reports_reason_on_unclean_teardown",
                "tests::inherited_fd_file_fails_closed_when_fd_dir_unreadable_or_entry_errors",
                "tests::stranger_p5_inherited_fd_file_must_refuse_symlink_and_dev_fd_dotdot",
                "tests::vault_passphrase_file_rejects_dot_and_dotdot_fd_bypasses",
                "tests::stranger_m5_inherited_fd_file_refuses_relative_path",
                "tests::fos_59587_4a_4b_4c_4d_inherited_fd_file_repairs",
                "tests::passphrase_on_stdin_is_refused_if_descriptor_3_has_the_same_file",
                "tests::passphrase_path_follows_links_before_dotdot_and_refuses_other_errors",
                "tests::service_worker_needs_its_wake_and_reports_a_failed_accept",
            ],
            "agt08_agt09": [
                "fos_ocvk_fos_dbon_budget_carve_race_cleanup_protection_and_cancel_reconcile",
                "fos_gy2p_fos_iqra_four_epistemic_states_and_live_capture_vs_old_receipt",
                "fos_ilfr_fos_6ybf_python_e2e_harness_passes",
                "fos_gy2p_absent_lagging_field_must_not_emit_stale_empty_string",
                "fos_iqra_failed_workspace_projection_reports_unknown_not_absent",
                "fos_iqra_field_above_clearance_changes_neither_answer_nor_size",
                "fos_iqra_historical_cut_does_not_leak_post_cut_live_budget",
                "fos_iqra_live_capsule_from_state_and_empty_sessions_slice",
                "fos_iqra_value_changed_after_cut_is_not_shown_as_current",
            ],
            "hst02": [
                "fos_3a9uy_rebuild_rejects_inconsistent_mail_at_the_first_bad_record",
                "fos_3a9uy_recipient_sequences_survive_a_lost_sender_ack_and_restart",
                "fos_3a9uy_unresolved_mail_keeps_its_key_across_restart_and_transports",
                "fos_b327_isolated_witness_depot_and_empty_atlas_rebuild",
                "fos_m58s_mismatched_request_id_rejected_on_both_unix_clients",
                "fos_p7br_lost_mail_ack_lease_conflict_honest_posture_and_redaction",
                "fos_go0s_interrupt_after_durable_intent_and_after_commit_reconcile_without_repeat",
                "fos_7gco_integrated_two_clean_attempts_and_negative_controls",
                "fos_7gco_python_e2e_harness_passes",
                "fos_7gco_operational_workspace_workflow",
                "fos_7gco_workspace_fork_compare_promote",
                "fos_zckc7_14_service_worker_keeps_a_file",
                "fos_7gco_live_unix_socket_workspace_mcp_and_fos",
                "fos_zckc7_2_plane_script_and_shell_self_test_pass",
                "fos_zckc7_10_every_method_checks_the_lock_and_the_log",
                "fos_zckc7_10_one_server_serves_a_profile",
                "fos_zckc7_10_another_writer_beside_a_server_keeps_one_log",
                "fos_zckc7_10_requests_see_what_others_wrote",
                "fos_zckc7_10_the_log_matches_every_reply",
                "fos_zckc7_4_a_promotion_keeps_what_others_changed",
                "fos_zckc7_6_a_harness_learns_what_became_of_a_lost_call",
                "workspace_checks_live_broker_material_before_publication",
                "fos_644h7_tests::fos_3a9uy_second_session_of_same_principal_cannot_read_first_sessions_mail",
                "fos_644h7_tests::fos_approval_list_two_agents_and_operator_over_real_sockets_across_restart",
                "fos_644h7_tests::hosted_crash_list_warns_when_records_evicted_past_256",
                "fos_644h7_tests::hosted_crash_records_and_sealed_partition_survive_server_restart",
                "fos_644h7_tests::hosted_cut_crash_files_fail_closed_on_restart",
                "fos_644h7_tests::hosted_cut_crash_store_refuses_crash_unlock_vault",
                "fos_644h7_tests::hosted_legacy_main_crash_partition_opens_reports_unopenable_and_warns_on_replace",
                "fos_zckc7_27_tests::mail_intent_cut_advances_number_and_profile_reopens",
                "fos_zckc7_27_tests::mail_intent_cut_same_key_new_op_refuses_before_append_and_reopens",
                "fos_zckc7_27_tests::migration_import_colliding_op_id_refuses_before_append_and_reopens",
                "fos_vcejd_tests::fos_vcejd_cancel_while_waiting_removes_call_without_running",
                "fos_vcejd_tests::fos_vcejd_wrong_id_on_mutator_tells_harness_op_and_reconcile",
                "fos_zckc7_26_tests::fos_zckc7_26_handler_panic_reports_unknown_and_typed_refusals",
                "fos_zckc7_26_tests::fos_zckc7_26_service_restart_releases_locks_during_replacement_spawn",
                "fos_zckc7_26_tests::fos_zckc7_26_silent_worker_honors_client_deadline_and_reaps_process",
                "fos_zckc7_26_tests::fos_zckc7_26_silent_worker_times_out_reaps_process_and_serves_other_clients",
                "fos_zckc7_26_tests::fos_zckc7_26_work_run_panic_marks_server_broken_without_poisoned_mutex",
                "fos_59528_socket_path_limit_exact_fit_and_one_byte_over",
                "fos_s37n_session_renew_writes_record_over_nerve_fos_and_mcp",
            ],
            "hst03": [
                "fos_bx8n_probe_hiding_one_feature_degrades_posture_and_blocks_brokered_work",
                "fos_jin4_withdrawn_grant_and_prompt_injection_deliver_zero_effects_to_peer",
                "fos_wt91_seeded_seam_bypass_fails_on_first_unmediated_action",
                "fos_exeh_integrated_two_attempts_and_python_e2e_harness",
                "fos_bx8n_workspace_situation_confinement_matches_live_workers_and_posture",
            ],
            "hst04": [
                "fos_u8ad_replay_readonly_archive_twice_preserves_bytes_and_avoids_duplicates",
                "fos_koil_omitting_one_interval_from_two_week_shadow_run_withholds_credit",
                "fos_074o_integrated_two_attempts_and_python_e2e_harness",
            ],
            "rel05": [
                "fos_3yqs_fos_bmkt_zero_write_diagnosis_and_missing_prerequisite_detection",
                "fos_znsu_python_e2e_harness_passes",
                "fos_rel05_plane_doctor_reports_crashed_service_regardless_of_reap_order",
                "fos_rel05_plane_doctor_verifies_live_and_dead_service_processes",
                "fos_rel05_symlinked_depot_objects_dir_must_not_pass",
            ],
            "rel06": [
                "fos_644h7_fos_qzqix_clearance_crash_views_and_fallback_harvest",
                "fos_9ocx0_python_e2e_harness_passes",
                "fos_644h7_persistence_tests::crash_records_and_sealed_partition_survive_restart",
                "fos_644h7_persistence_tests::crash_store_bounds_to_newest_256_and_counts_evicted",
                "fos_644h7_persistence_tests::cut_crash_files_in_middle_fail_closed",
                "fos_644h7_persistence_tests::evicted_harvest_floors_full_refuses_new_prefix_without_forgetting_old",
                "fos_644h7_persistence_tests::leftover_harvested_partition_must_not_resurrect_after_256_evictions",
                "fos_644h7_persistence_tests::legacy_partition_strict_8_field_store_and_prefix_scoped_floor",
                "fos_644h7_persistence_tests::reader_without_clearance_refused_after_restart",
            ],
            "sec05": [
                "fos_o8t7_fos_pio9_operator_unlock_broker_custody_and_simulated_seal",
                "fos_86nr_fos_p148_session_binding_rotation_revocation_and_canary_redaction",
                "fos_dq7u_python_e2e_harness_passes",
                "fos_k378y_cold_restart_restores_sealed_custody_and_fails_closed",
                "witness_rejects_nul_in_op_id_and_principal_preventing_preimage_ambiguity",
            ],
            "sec06": [
                "fos_2hpa_fos_x5o8_challenge_summary_auth_replay_and_independent_reviewer",
                "fos_qxau_python_e2e_harness_passes",
            ],
            "sec08": [
                "fos_nffg_fos_6165_authoritative_revocation_delegation_recovery_and_epistemic_tags",
                "fos_84jd_python_e2e_harness_passes",
            ],
            "sec11": [
                "fos_apl0_fos_udx2_merkle_completeness_non_use_rebuild_and_gap_withholding",
                "fos_9rk0_python_e2e_harness_passes",
                "audit_hardening_leaf_digest_log_escape_merkle_odd_leaf_checkpoint_and_subtree_normalization",
            ],
            "sta07": [
                "fos_vezt_race_authority_head_schema_owner_and_one_way_generated_views",
                "fos_ckj7_config_trial_withheld_health_reverts_advancing_history_and_retaining_authority",
                "fos_a2p2_python_e2e_harness_passes",
                "fos_ckj7_expired_trial_reverts_on_reopen_and_in_idle_server_loop",
            ],
            "sta09": [
                "fos_f2qz_fos_pe87_scoped_graph_reference_parity_and_hidden_non_interference",
                "fos_07es_python_e2e_harness_passes",
            ],
            "sta10_sta11": [
                "fos_kv9h_fos_ppr6_as_of_anchor_replay_divergent_chain_and_unknown_reasons",
                "fos_2abt_fos_c42v_deterministic_export_omitted_component_and_lost_reply_restore",
                "fos_2s7k_fos_ntyj_python_e2e_harness_passes",
            ],
            "sta01_hosted_mmr": [
                "fos_gmu0o_5_hosted_mmr_two_barrier_commit_and_reopen_parity",
                "fos_im684_hosted_sync_survives_successive_torn_slot_repairs",
                "fos_im684_hosted_only_one_linked_publication_can_follow_the_last_slot",
                "fos_im684_atlas_rebuild_uses_only_the_verified_mmr_cut",
                "fos_gmu0o_5_hosted_legacy_pre_mmr_log_opens_without_fabricating_root",
                "fos_gmu0o_5_hosted_reopen_rejects_tampered_and_truncated_frontier_and_slot",
                "fos_gmu0o_5_hosted_torn_last_line_recovery_and_whole_slot_removal_detection",
                "fos_gmu0o_5_hosted_sync_bench_measures_two_barrier_pl_effect",
            ],
            "deadlocks": [
                "egress_broker_refuses_at_once_when_silent_clients_fill_it",
                "egress_broker_shutdown_ends_when_its_socket_is_unlinked",
                "operator_read_is_answered_while_another_process_holds_the_depot",
                "service_worker_answers_a_ping_beside_a_silent_client",
                "service_worker_trickling_client_hits_total_deadline",
            ],
        },
    ),
    # FrankenFS serves its ext4 images, at the revision that constellation.lock names.
    "ffsd": dict(
        root="services/ffsd",
        network=True,
        targets={
            "src/lib.rs": ("lib", "ffsd", "ffsd"),
            "src/main.rs": ("bin", "ffsd", None),
            "tests/agt07.rs": ("test", "agt07", "agt07"),
            "tests/ffs_core.rs": ("test", "ffs_core", "ffs_core"),
            "tests/sto05.rs": ("test", "sto05", "sto05"),
            "tests/sto07.rs": ("test", "sto07", "sto07"),
            "tests/sto08.rs": ("test", "sto08", "sto08"),
            "tests/sto10.rs": ("test", "sto10", "sto10"),
            "tests/sto10_journal.rs": ("test", "sto10_journal", "sto10_journal"),
            "tests/sto14.rs": ("test", "sto14", "sto14"),
            "tests/sto15.rs": ("test", "sto15", "sto15"),
        },
        cases={
            "ffsd": [
                "branch::tests::three_way_merge_flags_conflicts_across_unrelated_bases",
                "branch::tests::three_way_merge_preserves_compacted_edits_and_detects_conflicts_both_directions",
                "ext4::tests::aborting_earlier_failed_tx_must_not_erase_later_committed_tx_in_same_slot",
                "ext4::tests::fsync_root_must_not_resurrect_unscrubbed_failed_publish_from_volatile_journal",
                "ext4::tests::publish_private_must_not_report_error_after_journal_commit_is_durable",
                "formats::tests::esp_cut_at_chunk_zero_must_not_corrupt_inactive_esp_or_bump_write_count",
                "formats::tests::validate_fat32_esp_and_btrfs_reject_hostile_geometry_fields",
                "lease_fence::tests::normalize_rel_path_and_acquire_refuse_journal_delimiters_at_first_door",
                "recovery_binding::tests::evaluate_recovery_evidence_rejects_corrupt_intermediate_span_flush_cut",
                "recovery_binding::tests::inspect_block_boundary_rejects_hostile_frnkext4_invalid_block_size",
                "recovery_binding::tests::trace_recorder_io_error_does_not_corrupt_sync_debt_or_durable_prefix",
                "recovery_binding::tests::inspect_block_boundary_rejects_corrupt_mac_and_truncated_frnkext4",
                "recovery_binding::tests::rename_ack_without_expected_content_or_log_returns_did_not_run_without_credit",
                "recovery_binding::tests::stream_digest_and_joint_tuple_prevent_delimiter_collisions_and_refuse_legacy_v1_digest",
                "recovery_binding::tests::unsynced_acks_with_sync_debt_return_did_not_run_without_credit",
                "recovery_binding::tests::write_ack_without_expected_content_returns_did_not_run_without_all_calls_proven",
                "server::tests::fos_7tr81_300_client_burst_delivers_server_busy_without_reset",
                "server::tests::fos_7tr81_panicking_request_unwinds_cleanly_reports_unknown_and_keeps_queued_distinct",
                "server::tests::fos_7tr81_shutdown_exits_promptly_when_socket_file_unlinked",
                "server::tests::fos_7tr81_slow_trickle_reader_hits_cumulative_reply_deadline",
                "server::tests::fos_7tr81_the_longest_client_name_can_write_with_the_operation_ids_of_the_shell",
                "server::tests::burst_532_refusals_deliver_server_busy_without_reset",
                "server::tests::oversized_lease_acquire_refused_before_mutating_without_frame_too_large",
                "server::tests::refusal_loop_flushes_queued_refusals_before_shutdown_exit",
                "server::tests::shutdown_does_not_unlink_replaced_socket_path",
                "server::tests::watch_poll_splits_oversized_reply_without_dropping_events",
                "server::tests::fos_59656_ffsd_check_unix_socket_path_exact_and_one_over",
                "workspace::tests::merge_queue_region_promotes_checked_proposal_after_author_closes_workspace",
                "device::tests::materialize_cut_preserves_lba_write_order_and_tears_over_prior_pending_write",
                "device::tests::materialize_cut_refuses_out_of_bounds_cut_seq_and_invalid_write_length",
                "ffs_core_volume::tests::read_file_refuses_sparse_file_exceeding_volume_limit",
                "ffs_core_volume::tests::max_file_bytes_uses_superblock_block_size_on_smaller_block_images",
            ],
            "agt07": [
                "fos_nyqv_sibling_fork_index_isolation_and_auto_checkpoint_policy",
                "fos_pth3_revoked_shared_target_lease_blocks_promotion_and_undo_discard",
                "fos_q3mj_check_manifest_owner_revalidation_merge_drivers_and_switch_power_cuts",
                "fos_fytb_stalled_seal_custody_survival_and_e2e_harness",
            ],
            "ffs_core": [
                "a_batch_has_one_verdict_and_separate_items_have_their_own",
                "a_cancelled_request_prepares_nothing",
                "a_change_too_large_for_the_journal_is_refused_whole",
                "a_power_failure_at_any_point_keeps_a_prefix_with_every_acknowledged_change",
                "a_reader_sees_a_change_only_after_its_verdict_and_a_rival_rename_loses",
                "a_reply_before_the_journal_boundary_is_noticed",
                "a_stalled_preparation_neither_blocks_nor_joins_a_later_one",
                "after_a_failed_boundary_nothing_is_served_until_the_image_is_opened_again",
                "an_image_that_ffsd_formats_has_a_journal_that_works",
                "cancellation_races_publication_and_the_loser_leaves_nothing",
                "the_socket_serves_an_image_with_a_journal_and_a_restart_keeps_it",
                "what_an_open_file_without_a_name_held_is_free_after_a_restart",
                "a_verdict_on_a_preparation_of_another_volume_touches_nothing",
            ],
            "sto05": [
                "fos_by1f_interleaved_mount_activations_and_isolated_cancel",
                "fos_cn1w_redirty_before_old_completion_preserves_newer_dirty_version",
                "fos_gknz_zero_allocation_dirty_ram_drain_and_fos_h3x2_uncovered_fsync_error",
                "fos_x7yw_fos_ea7s_fos_g6br_ucr37_private_abort_and_journal_prefix_recovery",
                "fos_mhng_fos_3gdx_hosted_ext4_remount_and_python_e2e_harness",
                "fos_7tr81_ext4_socket_server_idempotency_fencing_and_corrupt_refusal",
                "fos_0268x_vptb5_two_view_ledger_permutations_overwrite_rename_and_concurrency",
                "ext4_corrupt_inode_extent_and_append_fail_closed",
                "ffsd_json_parser_linear_on_large_payload_and_decodes_surrogate_pairs",
                "fos_7tr81_1000_sequential_pings_complete_without_accept_polling_delay",
                "fos_7tr81_over_limit_1mib_request_200_times_receives_server_busy",
                "fos_7tr81_over_limit_client_is_refused_and_slot_reclaimed",
                "fos_7tr81_shutdown_is_bounded_with_slow_reader_on_large_reply",
                "fos_7tr81_silent_client_does_not_block_write_sync_or_bounded_shutdown",
                "fos_7tr81_two_concurrent_writers_to_same_file_yield_one_serial_result",
                "fos_59656_ffsd_serve_and_client_socket_path_limit_exact_and_one_over",
                "ffsd_client_write_stdin_refuses_oversized_sock_before_reading_stdin",
            ],
            "sto07": [
                "fos_926s_fos_du26_publication_rename_overflow_rescan_and_pl_build",
                "fos_jzeq_python_e2e_harness_passes",
            ],
            "sto08": [
                "fos_o63d_fos_0ro0_stable_virtual_inodes_origin_index_and_metadata_only_copyup",
                "fos_l0zx_fos_6lnc_quota_copyup_refusal_and_open_unlinked_snapshot_handle",
                "fos_8mri_fos_hfox_whiteout_rename_crash_and_incremental_diff_merge",
                "fos_awys_fos_ispp_funded_seal_handoff_compaction_crash_and_e2e_harness",
            ],
            "sto10": [
                "fos_3uj6m_1_crash_state_builder_unit_cases_sampling_and_journaled_control",
                "fos_zhab_corpus_alteration_or_removal_detected_before_credit",
                "fos_iyxc_exhaustive_write_and_flush_cuts_pass_and_omitted_cut_fails",
                "fos_8het_dishonest_flush_same_device_replica_rejected_vs_independent_replica",
                "fos_vt0q_integrated_campaign_and_python_e2e_harness",
                "fos_7tr81_fsck_validate_accepts_hard_linked_files_and_rejects_bad_link_counts_or_dir_links",
                "fos_7tr81_full_volume_overwrite_refuses_enospc_without_touching_old_file",
                "fos_7tr81_non_journaled_create_and_overwrite_every_subset_is_readable",
                "fos_7tr81_non_journaled_rename_between_dirs_every_subset_keeps_at_least_one_name",
                "fos_7tr81_non_journaled_rename_over_existing_every_subset_preserves_name_and_content",
                "fos_7tr81_non_journaled_truncate_mkdir_grown_dir_and_rmdir_survive_follow_up_write",
                "fos_7tr81_non_journaled_unlink_every_subset_is_complete_old_or_absent",
                "fos_7tr81_offline_ext4_writers_refuse_damaged_volume_while_readers_still_read",
                "fos_7tr81_plain_open_file_refuses_every_mutating_method_on_damaged_volume",
                "fos_7tr81_unordered_single_flush_control_and_full_volume_rename_refusal",
                "fos_7tr81_open_bytes_refuses_deleted_inode_slot_on_create_and_mkdir_cuts",
                "fos_7tr81_e2fsck_brings_back_no_wrong_file_from_a_reused_inode",
                "fos_7tr81_fsck_validate_agrees_with_e2fsck_on_the_remaining_operations",
                "fos_7tr81_a_client_admitted_before_a_failed_sync_gets_no_answer_from_memory",
                "failed_sync_stops_ext4_volume_reports_outcome_unknown_and_writes_nothing_at_shutdown",
                "fsck_validate_matches_e2fsck_on_all_served_crash_cuts",
                "fsck_validate_refuses_e2fsck_rejected_corruptions_and_accepts_linux_deleted_inodes",
            ],
            "sto10_journal": [
                "fos_iyxc_truncate_works_and_refuses_dir_missing_and_over_limit",
                "fos_iyxc_ffscore_open_replay_drop_1000_rss_stays_bounded",
                "fos_iyxc_journaled_crash_campaign_w1_to_w4_with_tears_and_replay_cuts",
                "fos_zhab_journaled_corpus_matches_frozen_spec_and_catches_tampering",
                "fos_iyxc_seeded_mistakes_fail_for_their_own_reasons",
            ],
            "sto14": [
                "fos_isds_bind_alias_ancestor_rename_hardlink_and_frozen_base_fenced",
                "fos_ynad_delayed_mapped_write_survives_expiry_and_blocks_successor_until_sync",
                "fos_ae5k_region_close_reboot_token_fence_lost_cli_retry_and_e2e_harness",
            ],
            "sto15": [
                "fos_peeo_fos_k44g_dual_esp_fat_policy_and_readonly_secondary_formats",
                "fos_50o0_python_e2e_harness_passes",
            ],
        },
    ),
    # FrankenSQLite at the revision that constellation.lock names, and what that needs.
    "atlasd": dict(
        root="services/atlasd",
        network=True,
        targets={
            "src/lib.rs": ("lib", "atlasd", "atlasd"),
            "src/main.rs": ("bin", "atlasd", None),
            "tests/stranger_audit_repairs.rs": ("test", "stranger_audit_repairs", "stranger_audit_repairs"),
            "tests/scoped_walk.rs": ("test", "scoped_walk", "scoped_walk"),
            "tests/deadlocks.rs": ("test", "deadlocks", "atlasd-deadlocks"),
        },
        cases={
            "atlasd": [
                "hosted::tests::a_copy_of_the_whole_log_answers_for_every_prefix_as_the_plane_does",
                "hosted::tests::a_gap_a_broken_chain_and_a_missing_field_stop_the_projector",
                "hosted::tests::a_record_that_contradicts_the_log_changes_nothing",
                "hosted::tests::batching_does_not_matter",
                "hosted::tests::the_comparison_notices_one_changed_row",
                "hosted::tests::refuses_mail_delivery_without_intent",
                "hosted::tests::tampered_record_hash_unknown_schema_ver_and_max_seq_overflow_are_refused",
                "hosted::tests::mail_sessions_with_same_key_stay_separate",
                "hosted::tests::refuses_mail_delivery_differing_from_intent",
                "hosted::tests::refuses_mail_ack_without_committed_send",
                "hosted::tests::refuses_foreign_mail_ack_and_invalid_mail_admission",
                "hosted::tests::u64_fields_above_i64_max_agree_between_plane_and_sql",
                "hosted::tests::imported_mail_origin_and_null_inbox_number",
                "hosted::tests::every_kind_schema_ver_parity",
                "hosted::tests::assemble_scoped_refuses_public_operation_pointing_at_hidden_record",
                "hosted::tests::schema_tables_match_sqlite_schema_and_digest_covers_imported_transcripts",
                "hosted::tests::v1_file_opened_as_v2_is_refused_before_reading",
                "hosted::tests::imported_mail_and_transcript_validation_table_matches_plane",
                "hosted::tests::scoped_request_done_of_other_session_under_same_op_id_never_leaks",
                "hosted::tests::fos_lvb12_1_mail_reply_receipt_and_digest_refusals_match_plane",
                "hosted::tests::fos_c0vum_1_only_the_recipient_settles_a_letter",
                "hosted::tests::fos_59697_p1_p6_atlasd_live_mail_id_and_operator_atlas_rebuild_hiding",
                "hosted::tests::fos_lvb12_atlasd_projects_lease_revoke_and_refuses_forged_events",
                "hosted::tests::fos_lvb12_contact_visibility_and_validation_parity_with_hosted_atlas",
                "hosted::tests::session_renew_projects_and_matches_hosted_atlas_views",
                "hosted::tests::a_session_record_that_the_plane_refuses_stops_the_projector",
                "hosted::tests::fos_lvb12_atlasd_projects_slots_and_agrees_on_public_visibility",
                "hosted::tests::fos_lvb12_slot_table_rules_refused_by_both_server_and_atlasd",
                "hosted::tests::fos_lvb12_wrong_challenge_digest_refused_by_plane_and_store",
                "hosted::tests::plane_and_store_agree_on_single_field_kind_event_and_method_mutations",
                "hosted::tests::scoped_store_strips_foreign_request_keys_and_matches_equal_rights_peers",
                "hosted::tests::fos_lvb12_the_end_of_a_session_closes_the_leases_that_the_plane_ends",
                "project::tests::a_missing_record_stops_the_projector",
                "project::tests::an_unknown_kind_and_an_unusable_field_stop_the_projector",
                "project::tests::the_chain_covers_every_byte_of_every_record",
                "query::tests::a_limit_ends_the_answer_and_says_so",
                "query::tests::a_log_that_the_plane_wrote_reads_the_same_in_sql",
                "query::tests::a_log_that_was_changed_gets_no_answer_and_an_unfinished_line_does_not_count",
                "query::tests::a_question_makes_no_profile",
                "query::tests::a_question_without_an_end_is_stopped_in_time",
                "query::tests::a_write_that_got_past_the_check_would_still_fail",
                "query::tests::an_answer_has_its_columns_and_every_kind_of_value",
                "query::tests::every_refusal_has_a_listed_code",
                "query::tests::only_one_select_gets_through",
                "query::tests::the_command_line_is_read_or_refused",
                "query::tests::incomplete_history_is_reported_in_answers",
                "query::tests::min_anchor_accepts_plane_meta_anchor_and_rejects_malformed",
                "query::tests::min_anchor_with_scope_never_reveals_real_log_length",
                "query::tests::scoped_cli_flags_validate_and_document_no_auth",
                "query::tests::min_anchor_at_below_anchor_is_contradiction_both_unscoped_and_scoped",
                "query::tests::min_anchor_diverged_history_refuses_immediately_and_never_answers",
                "query::tests::min_anchor_shorter_log_waits_and_refuses_or_succeeds_when_write_arrives",
                "query::tests::scoped_query_two_logs_differing_only_in_hidden_mail_match_byte_for_byte",
                "query::tests::scoped_query_100k_hidden_mails_matches_without_them",
                "query::tests::scoped_tables_match_hosted_plane_query_for_oracle_across_generated_logs",
                "query::tests::min_anchor_takes_the_key_of_the_callers_own_operation",
                "query::tests::scoped_query_hides_foreign_swarm_runs_and_unlisted_methods_with_and_without_session",
                "query::tests::fos_lvb12_1_mail_reply_ack_mark_read_and_import_visibility_matches_plane_and_spec",
                "query::tests::scoped_query_strips_foreign_request_keys_and_agrees_for_peer_readers",
                "replicas::tests::a_copy_that_is_interrupted_while_it_is_rebuilt_does_not_answer_for_the_head",
                "replicas::tests::a_failing_query_is_told_from_a_missing_prefix",
                "replicas::tests::a_read_gets_the_prefix_it_names_or_an_error",
                "replicas::tests::replica_reads_are_read_only_and_bounded_in_time_and_size",
                "simdisk::tests::a_sector_arrives_with_all_that_was_written_to_it",
                "simdisk::tests::a_torn_write_keeps_any_of_its_sectors",
                "simdisk::tests::an_operation_fails_once_and_a_write_leaves_half",
                "simdisk::tests::only_what_was_synced_is_certain_to_survive",
                "store::tests::a_batch_applies_whole_and_batching_does_not_matter",
                "store::tests::a_batch_must_start_where_the_copy_ends",
                "store::tests::a_copy_that_is_ahead_or_holds_other_records_is_found_out",
                "store::tests::a_statement_that_fails_takes_the_whole_batch_with_it",
                "store::tests::cancelling_at_any_statement_leaves_the_copy_as_it_was",
                "store::tests::every_setting_reads_back_and_an_unknown_one_is_refused",
                "store::tests::the_digest_sees_one_changed_value",
                "store::tests::negative_seq_forged_genesis_and_max_seq_wrap_are_refused",
                "store::tests::select_params_refuses_broken_store_without_running_pragmas",
                "qualify::tests::held_back_reader_still_answers_every_batch_prefix",
                "qualify::tests::projector_waits_for_round_started_after_batch_not_in_flight",
                "qualify::tests::resume_refuses_divergent_or_ahead_checkpoints",
                "qualify::tests::reader_error_or_panic_in_middle_ends_with_that_error_without_hanging",
                "qualify::tests::readers_sampled_all_four_configs_have_prefixes_and_refusals",
                "verify::tests::digest_distinguishes_types_neg_zero_truncation_and_borders",
                "verify::tests::verifiable_params_neg_zero_and_scoped_at_prefix_roundtrip",
                "verify::tests::verifiable_nondeterministic_and_unordered_queries_refused_and_unknown",
                "verify::tests::verifiable_scoped_receipt_checked_by_owner_lesser_and_peer_and_survives_log_growth",
                "verify::tests::verifiable_stranger_receipt_input_validation",
                "verify::tests::verifiable_truncation_by_rows_roundtrips_and_detects_tampering",
                "verify::tests::verifiable_single_byte_mutations_in_receipt_log_and_statement_never_match",
                "verify::tests::verifiable_v1_receipt_returns_unknown_schema_version_mismatch_never_differs",
                "verify::tests::verify_cli_options_refuse_zero_seconds_and_repeated_flags",
            ],
            "scoped_walk": [
                "atlasd_scoped_queries_succeed_after_every_record_kind",
                "scoped_export_atlas_query_workspace_atlas_and_store_agree_across_links_prefixes_and_unfinished_requests",
            ],
            "stranger_audit_repairs": [
                "opposite_check_profile_mode_0755_refused_without_chmod",
                "part1_imported_mail_without_recipient_must_be_refused",
                "part1_forged_principal_imported_mail_must_be_refused",
                "part1_imported_mail_extra_keys_negative_id_and_bad_dates_checked",
                "part3_query_verifiable_scope_must_not_produce_receipt_that_verify_rejects_as_invalid",
                "opposite_check_store_cut_refuses_wrong_schema_version",
                "part1_transcript_import_must_neither_silently_drop_nor_accept_forged",
                "part3_verify_receipt_symlink_and_fifo_refused_without_hanging",
                "part3_verifiable_function_allowlist_refuses_engine_known_unlisted_and_table_functions",
                "opposite_check_mail_send_commit_receipt_enforced",
                "part1_transcript_import_chaining_and_unknown_session_event_refused_by_name",
                "opposite_check_scoped_verifier_returns_receipt_unknown_on_short_and_forked_logs",
                "part3_verifiable_tie_order_rules_refuse_every_ambiguous_form_and_accept_identical_ties",
                "part4_replicas_read_limited_must_enforce_wait_limit_and_name_what_it_waited_for",
                "part2_scoped_min_anchor_must_not_be_binary_search_oracle_for_hidden_length",
                "part4_mmr_pending_publication_during_wait_must_not_fail_immediately",
                "part1_imported_transcripts_hidden_from_scoped_callers_visible_to_operator",
                "part2_sql_surface_pragmas_explain_attach_file_funcs_and_limits",
                "part2_scoped_verifiable_must_not_leak_raw_length_or_seq_gaps",
                "part3_verifiable_subquery_outer_column_harm_depends_on_insertion_order",
                "a_profile_that_nobody_can_write_is_answered_and_stays_as_it_was",
                "scoped_earlier_cut_ignores_later_operator_flags_and_verifies",
                "deeply_nested_and_oversized_sql_refused_without_stack_overflow",
                "a_filter_with_many_conditions_is_answered_and_verified_up_to_the_parsers_own_limit",
                "queries_inside_each_other_have_a_limit_although_the_parser_has_none",
                "damaged_log_projection_errors_report_witness_chain_tampered",
                "duplicate_non_mail_op_intent_does_not_overwrite_mail_admission_cut",
                "zero_timeout_select_cancels_deterministically_and_oversized_min_anchor_refused",
                "operator_flag_cannot_be_downgraded_by_later_false_request_done",
                "scoped_query_refusals_redact_raw_witness_seqs_and_hashes",
                "alive_guard_drop_releases_pool_lock_before_dropping_queued_watch",
                "checkpoint_refuses_non_wal_in_memory_store",
                "query_command_accepts_double_dash_separator_and_leading_sql_comments",
                "filters_inside_each_other_are_answered_or_refused_at_any_depth",
            ],
            "atlasd-deadlocks": [
                "a_read_runs_on_the_copy_that_becomes_free_first",
            ],
        },
    ),
    "fos-image": dict(
        root="tools/fos-image",
        targets={
            "src/lib.rs": ("lib", "fos_image", "fos-image"),
            "src/main.rs": ("bin", "fos-image", None),
            "tests/rel01.rs": ("test", "rel01", "rel01"),
            "tests/rel01_g3.rs": ("test", "rel01_g3", "rel01_g3"),
            "tests/rel01_release.rs": ("test", "rel01_release", "rel01_release"),
            "tests/sta08.rs": ("test", "sta08", "sta08"),
        },
        cases={
            "fos-image": [
                "installer::audit_tests::cold_journal_slot_status_rejects_torn_magic_zero_mac_invalid_state_and_bad_hmac",
            ],
            "rel01": [
                "fos_ed25519_rfc8032_vectors_and_kernel_crypto_cross_verify",
                "fos_p3h_generate_both_arches_and_reject_swapped_architecture_payloads",
                "fos_4877_gpt_layout_validation_and_overlapping_slot_extents_refusal",
                "fos_01nn_deterministic_signed_sidecar_and_offset_tamper_refusal",
                "fos_m521_candidate_verification_layout_mismatch_and_boot_journal_trials",
                "fos_y6wn_fos_lax0_python_e2e_harness_passes",
                "fos_axctx_guest_enforces_sealed_entry_manifest_and_rejects_inconsistent_archives_both_isas",
                "fos_sqciw_signed_slot_says_where_its_programs_may_send_and_how_often_they_change_files",
                "bootfs_rejects_control_char_injection_in_version_and_arch",
                "gpt_signature_covers_entry_order_unique_guid_attributes_and_rejects_unsigned_slack",
                "fos_boot_cold_rejects_tampered_sidecar_dag_kernel_and_utf8",
            ],
            "rel01_g3": [
                "fos_dv1w_fos_1ga3_disposable_installer_cuts_and_cross_root_double_build",
                "fos_c3vp_python_e2e_harness_passes",
                "disposable_guardrails_atomic_writes_and_slot_b_protection",
            ],
            "rel01_release": [
                "build_log_parser_records_observed_settings_never_defaults_and_refuses_missing_or_wrong_target",
                "finished_image_tamper_in_esp_a_or_esp_b_fails_readback_and_verify",
                "rel03_scripts_read_2a_release_records_and_pass_unit_suite",
                "release_mode_builds_verifies_and_reads_back_efi_for_both_arches",
                "release_mode_refuses_dirty_or_non_git_source_tree",
                "release_mode_refuses_every_missing_required_input_without_writing_output",
                "release_mode_refuses_placeholder_wrong_pe_arch_and_public_fixture_seed",
                "release_mode_refuses_planted_changed_byte_and_stale_inputs",
                "release_mode_ties_build_log_source_dir_and_lock_to_source_tree",
            ],
            "sta08": [
                "fos_uwmif_fos_g6uik_inactive_staging_cold_warm_separation_and_witness_endurance",
                "fos_hgl71_fos_sj7rg_thresholds_crash_cuts_and_floor_pending_reconciliation",
                "fos_0c1ty_fos_sulbf_spent_grant_migration_fence_and_dual_journal_recovery",
                "fos_jtrdg_python_e2e_harness_passes",
                "step_floor_pending_recovers_from_crash_after_cold_publish_and_refuses_premature_cold_floor",
            ],
        },
    ),
    "fos-sh": dict(
        root="tools/fos-sh",
        targets={
            "src/lib.rs": ("lib", "fos_sh", "fos-sh"),
            "src/main.rs": ("bin", "fos-sh", "fos-sh-main"),
            "examples/guest.rs": ("example", "guest", None),
            "tests/run01.rs": ("test", "run01", "run01"),
            "tests/mail_live.rs": ("test", "mail_live", "mail_live"),
            "tests/mcp_versions.rs": ("test", "mcp_versions", "mcp_versions"),
        },
        cases={
            "fos-sh": [
                "ffsd_client::tests::fos_zckc7_6_a_change_without_an_answer_is_asked_for_by_its_id",
                "ffsd_client::tests::fos_59528_ffsd_client_refuses_socket_path_one_byte_over_limit",
                "guest::tests::notes_require_sync_fresh_names_and_exact_readback",
                "guest::tests::split_input_never_runs_a_truncated_or_invalid_command",
                "guest::tests::waits_and_generation_bind_replies_and_refunds",
                "plane_client::tests::fos_zckc7_25_a_warning_of_the_plane_is_a_line",
                "plane_client::tests::fos_zckc7_4_every_command_can_name_a_deadline",
                "plane_client::tests::fos_zckc7_5_a_lost_reply_names_the_question_that_settles_it",
                "plane_client::tests::fos_zckc7_5_the_class_of_a_refusal_is_the_exit_code",
                "plane_client::tests::fos_zckc7_6_a_refusal_says_how_to_get_an_approval",
                "plane_client::tests::fos_zckc7_6_every_command_can_name_an_approval",
                "plane_client::tests::fos_zckc7_6_no_advice_from_words_that_are_no_command_line",
                "plane_client::tests::plane_client_enforces_request_id_correlation_and_error_envelopes",
                "plane_client::tests::fos_59528_plane_client_refuses_socket_path_one_byte_over_limit",
                "plane_client::tests::fos_ykkdu_1_refusal_shows_error_fix_with_reasons_and_visible_filter",
                "plane_client::tests::fos_ykkdu_advice_after_a_lost_vote_and_wide_cursors",
                "plane_client::tests::mail_recovery_plan_matches_idem_and_refuses_oversized_unsaved_session_frame",
                "plane_client::tests::valid_swarm_receipt_accepts_hex_and_legacy_decimal_op_ids",
                "plane_client::tests::status_contract_violations_return_typed_protocol_violation_variant",
                "exec::zone_confinement_tests::fos_jump3_a_command_of_a_zone_is_a_file_of_its_image",
                "exec::zone_confinement_tests::fos_jump3_a_zone_record_keeps_the_digest_of_its_image",
                "exec::zone_confinement_tests::fos_jump3_an_image_needs_the_plane",
                "exec::zone_confinement_tests::fos_jump3_no_program_of_a_zone_is_started",
                "exec::zone_confinement_tests::host_zone_blocks_dangling_and_parent_symlink_escapes_and_confines_cp_and_zones_state",
                "exec::zone_confinement_tests::host_zone_touch_refuses_escaping_and_dangling_symlinks",
                "exec::zone_confinement_tests::failed_mid_write_in_shell_ends_session_for_second_command_and_sync",
                "exec::zone_confinement_tests::mount_ext4_root_keeps_session_arc_and_preserves_path_on_failed_remount",
                "exec::zone_confinement_tests::init_or_open_ext4_root_aborted_bootstrap_leaves_valid_fs_cleared",
                "exec::zone_confinement_tests::zone_overwrite_refuses_special_entry_before_any_write_and_reports_after_swap_cleanup",
                "parser::tests::param_default_deep_quoted_nesting_refused_without_stack_overflow",
                "parser::tests::param_default_unquoted_for_and_echo_preserve_inner_quotes",
                "exec::advised_command_tests::fos_lvb12_1_the_shell_takes_the_command_it_advises",
                "exec::whole_report_tests::fos_59941_a_person_reads_each_finding_in_the_logs",
                "exec::whole_report_tests::fos_59941_a_person_reads_the_whole_request",
                "exec::whole_report_tests::fos_60361_a_person_reads_the_requests_of_everybody",
                "exec::whole_report_tests::fos_60361_a_person_reads_the_whole_report_of_the_doctor",
                "exec::whole_report_tests::fos_zckc7_5_doctor_logs_escapes_controls_in_all_filled_lists",
                "ext4_volume::tests::inode_encode_preserves_unknown_bytes_for_128_and_256",
                "ext4_volume::tests::failed_mid_write_keeps_valid_fs_cleared_and_forces_check_on_reopen",
                "ext4_volume::tests::s_state_error_and_orphan_bits_trigger_check_and_survive_close",
                "ext4_volume::tests::failed_write_ends_session_for_same_volume_and_sync_failure",
                "ext4_volume::tests::disk_write_order_enforces_every_sync_barrier_and_clean_create",
                "ext4_volume::tests::inode_decode_refuses_eh_max_above_four",
                "ext4_volume::tests::session_open_refuses_image_replaced_before_lock",
                "ext4_volume::tests::power_cut_after_every_block_write_preserves_old_or_new_and_no_in_place_reuse",
                "ext4_volume::tests::fsck_rejects_all_six_e2fsck_invalid_image_kinds",
                "ext4_volume::tests::reopen_if_same_file_does_not_corrupt_session_path_on_race",
                "ext4_volume::tests::a_closed_image_is_free_while_a_forked_child_still_has_its_file",
                "ext4_volume::tests::pre_write_sync_error_ends_session_for_every_mutator_and_prevents_block_reuse",
                "ext4_volume::tests::stale_second_volume_handle_is_refused_before_first_byte",
                "ext4_volume::tests::other_tool_entry_kinds_and_hard_links_open_list_and_pass_fsck",
                "ext4_volume::tests::format_memory_starts_with_empty_dirty_and_freed_sets",
                "ext4_volume::tests::fsck_rejects_invalid_special_and_symlink_inodes",
                "ext4_volume::tests::create_new_falls_back_when_hard_link_is_unsupported_or_denied",
                "exec::zone_confinement_tests::zone_overwrite_disk_truth_and_registry_sync_across_every_failure_step",
                "exec::zone_confinement_tests::whole_request_rejects_mismatched_op_id_and_escape_json_controls_preserves_values",
                "exec::zone_confinement_tests::a_broken_write_to_the_image_says_whether_the_change_may_be_there",
            ],
            "run01": [
                "run01_nested_substitutions_and_quoted_delimiters_match_posix",
                "run01_pipeline_admission_failure_retires_stages_pipes_and_reservations",
                "run01_nerve_completion_quotes_whitespace_and_blocks_substitutions",
                "run01_interrupt_blocked_reader_drains_job_region_with_sigint_status",
                "fos_x1v6_python_e2e_harness_passes",
                "fos_sh_ext4_volume_corrupt_inode_extent_and_append_fail_closed",
                "plane_client_json_parser_linear_on_large_strings_and_strict_surrogates",
                "fos_59528_fos_sh_socket_path_limit_exact_and_one_over",
                "fos_all_leaves_three_case_contract_table",
                "fos_approval_list_refuses_missing_or_wrong_type_fields",
                "fos_efmqq1_live_plane_situation_and_doctor_agree",
                "fos_efmqq1_offline_situation_and_service_forms_agree",
                "fos_efmqq1_wf4_and_wf6_hosted_e2e",
                "fos_lvb12_1_mail_fake_plane_contract_and_safety",
                "fos_part2_approval_status_accepts_unknown_null_effect",
                "fos_part2_audit_certs_accept_verified_null_reason",
                "fos_part2_config_get_accepts_unrecorded_null_value",
                "fos_part2_crash_view_accepts_boot_public_without_backtrace_or_frames",
                "fos_part2_situation_mismatched_request_id_does_not_echo_peer_text",
                "fos_part3_exposure_grant_and_config_trial_window_ms",
                "fos_sh_exec_ls_partial_error_while_10000_boundary_and_set_grouped_options",
                "fos_sh_item2_exec_sync_while_limit_ls_find_mkdir_set_tr_and_selftest_stdout",
                "fos_sh_item2_self_test_refuses_missing_or_empty_nerve_dir",
                "fos_sh_item3_parser_hostile_inputs_bounded_and_fail_closed",
                "fos_sh_ls_long_outside_zone_does_not_follow_symlinks",
                "fos_sh_set_u_nounset_and_default_expansion",
                "fos_situation_missing_field_never_invents_zero_or_false_table",
                "fos_ykkdu_2_lost_reply_query_settles_every_mutating_method",
                "fos_ykkdu_point1_command_table_rejects_bogus_dry_run_and_approval",
                "fos_ykkdu_point2_negative_and_contradictory_booleans_refuse",
                "fos_ykkdu_point3_situation_refusal_partial_and_budget_honesty",
                "fos_ykkdu_point4_strict_field_validation_and_secret_rotate_guard",
                "fos_ykkdu_point5_json_refusals_and_zone_create_malformed_exit_14",
                "fos_ykkdu_point6_history_redaction_real_file",
                "fos_ykkdu_review_option_positions_and_situation_edge_cases",
                "fos_ykkdu_table_cross_checked_against_plane_methods_table",
                "fos_ykkdu_the_shell_refuses_a_command_line_it_would_misread",
                "fos_zone_honest_builtin_jail_no_invented_authority_and_legacy_state",
                "fos_3a9uy_doctor_failed_exits_13_with_full_stdout",
                "fos_3a9uy_doctor_passed_exits_0",
                "fos_3a9uy_doctor_did_not_run_exits_7_or_10_with_full_stdout",
                "fos_3a9uy_a_restart_whose_token_is_withheld_succeeds",
                "fos_3a9uy_doctor_unknown_status_exits_14_malformed",
                "fos_3a9uy_on_ffsd_only_the_code_says_that_a_path_names_nothing",
                "fos_fix12_1b_anchor_as_of_unknown_verified_and_malformed",
                "fos_fix12_1b_atlas_rebuild_mismatch_exits_13_and_says_what_was_replaced",
                "fos_3a9uy_an_image_with_features_that_the_shell_does_not_keep_is_refused",
                "fos_fix12_1b_false_integrity_flags_exit_14",
                "fos_fix12_1b_audit_cert_verdicts_and_covers",
                "fos_fix12_item2_background_refused_before_execution",
                "fos_fix12_item2_ffsd_malformed_watch_and_lease_exit_14",
                "fos_fix12_item2_dry_run_effect_preview_and_plane_values",
                "fos_fix12_1b_false_service_checks_exit_13_with_reply",
                "fos_fix12_1b_situation_doctor_codes_and_missing_posture",
                "fos_fix12_item2_touch_real_mtime_host_ext4_and_ffsd_15",
                "fos_fix12_item2_stale_zones_printf_bg_and_selftest_nerve_dir",
                "fos_3a9uy_touch_on_an_image_changes_only_the_times_of_the_inode",
                "fos_59941_a_shortened_answer_is_an_answer",
                "fos_60361_a_full_report_comes_from_the_socket_for_people",
                "fos_3a9uy_write_file_preserves_unknown_inode_bytes_and_refuses_non_256",
                "fos_3a9uy_ffsd_io_timeout_and_activation_cancelled_exit_codes",
                "fos_3a9uy_ext4_image_lock_unclean_recovery_and_readonly",
                "fos_3a9uy_mail_inbox_and_events_unknown_subject_exits_10",
                "fos_3a9uy_anchor_verify_unknown_exits_7_and_preserves_envelope",
                "fos_3a9uy_swarm_and_edit_status_malformed_receipt_exit_14_while_start_exits_11",
                "fos_3a9uy_create_file_never_replaces_and_remount_keeps_lock",
                "fos_3a9uy_terminal_escapes_filtered_once_in_text_and_raw_in_json",
                "fos_3a9uy_open_file_read_only_checks_unclean_and_all_five_ensure_writable",
                "fos_3a9uy_crafted_directory_and_open_bytes_geometry_refusals",
                "fos_3a9uy_fos_sync_and_session_detect_replaced_image",
                "fos_3a9uy_swarm_and_edit_status_contract_violations_exit_14",
                "fos_60584_situation_quotes_length_cap_json_once_and_no_controls",
                "fos_3a9uy_vote_ends_session_before_ask_and_refuses_changed_request",
                "fos_3a9uy_deadline_timeout_read_exits_8_change_exits_11",
                "fos_3a9uy_mcp_serve_never_exits_1",
                "fos_3a9uy_ls_raw_in_pipe_file_cmdsubst_and_escaped_on_terminal",
                "fos_3a9uy_malformed_approval_text_of_and_negative_counters",
                "fos_zckc7_5_situation_shows_whole_atlas_cut_and_marks_overlong_cut",
                "fos_zckc7_5_doctor_rejects_wrong_type_observed_reads_with_exit_14",
                "fos_3yqs_fos_bmkt_doctor_tables_and_healthy_profiles",
                "fos_bmkt_a_failed_check_is_an_issue_whatever_its_severity",
                "vote_second_session_register_timeout_and_refusal",
                "foreign_text_escaped_once_in_terminal_and_raw_in_json",
                "fos_sh_refuses_loose_or_symlinked_session_store_and_overlong_real_socket",
                "fos_situation_refuses_unsafe_session_store_and_read_only_malformed_reply_reports_wrote_none",
                "fos_sh_connects_to_pinned_canonical_socket_and_creates_private_store_under_umask",
                "host_zone_redirection_and_mv_refuse_symlink_escape",
                "zone_create_protects_other_writers_and_unknown_ffsd_state",
                "ext4_image_with_external_ea_block_is_refused_before_write",
                "fos_cli_dashdash_positionals_and_unknown_option_secret_redaction",
                "completion_quote_breakout_history_redaction_and_cmd_subst_parsing",
                "ext4_init_root_concurrency_recovery_and_symlink_fifo_guards",
                "an_image_is_made_beside_the_files_of_a_dead_process_and_under_a_long_name",
                "ffsd_live_flag_op_id_uniqueness_zone_recreate_and_ext4_emlink",
                "zone_exec_reports_exit_16_when_table_update_is_fenced",
                "ext4_rejects_reserved_dir_inode_zombie_inodes_and_overlapping_extents",
                "ffsd_retry_pre_dedup_refusals_return_outcome_unknown",
                "identity_auth_local_console_requires_terminal_and_routes_to_oper_sock",
                "identity_auth_local_console_epoch_checks_with_terminal",
                "mutating_malformed_reply_exits_11_outcome_unknown_and_repl_bounds_line_length",
                "fos_sh_refuses_cross_dir_oper_hardlink_and_mcp_serve_canonical_paths",
                "fos_sh_mcp_serve_observer_strips_ambient_env_and_how_to_ask_refuses_hidden_chars",
            ],
            "fos-sh-main": [
                "tests::fos_sh_t50_capsule_verifier_checks_live_session_and_withheld_vault",
            ],
            "mail_live": [
                "fos_lvb12_1_live_exchange_fos_and_mcp_survives_restart",
                "fos_lvb12_1_live_lost_reply_retry_delivers_one_letter",
                "fos_lvb12_1_live_pagination_with_mid_walk_arrival",
                "fos_j446s_a_read_only_session_reads_and_never_changes_from_the_shell",
                "live_plane_kills_child_on_unparseable_ready_line",
                "fos_808v_mail_and_leases_end_to_end",
            ],
            "mcp_versions": [
                "fos_du69l_1_mcp_serve_and_socket_allow_initialize_after_2026_07_28",
                "fos_du69l_1_mcp_serve_walks_all_protocol_versions",
            ],
        },
    ),
    "fos-utils": dict(
        root="tools/fos-utils",
        targets={
            "src/lib.rs": ("lib", "fos_utils", "fos-utils"),
            "src/main.rs": ("bin", "fos-utils", None),
            "tests/run02.rs": ("test", "run02", "run02"),
        },
        cases={
            "fos-utils": [
                "utils::audit_tests::cp_recursive_checks_parent_and_rejects_impossible_dry_run_paths",
                "utils::audit_tests::mkdir_canonicalizes_planned_dirs_for_aliases_and_children",
            ],
            "run02": [
                "fos_bzo5_cp_tree_preserves_symlink_identity_and_rm_quarantines_outside_branch",
                "fos_rlps_extended_option_boundaries_and_sha256_vectors",
                "fos_rviv_malformed_robot_request_returns_parseable_envelope_with_stderr_diagnostics",
                "fos_3l7v_ssh_client_logs_into_both_servers_and_refuses_ungranted_port_forwarding",
                "fos_lhhz_python_e2e_harness_passes",
                "fos_utils_ssh_cli_refuses_without_claiming_connection",
                "fos_utils_item2_honesty_truncation_dry_run_stat_and_stdout_write_failure",
                "run02_ykkdu_point7_refuses_unused_dry_run_and_limit",
            ],
        },
    ),
}
# How many files scripts/check_format.py excuses. Whoever formats some lowers it, and nobody raises it.
STILL_UNFORMATTED = 60
PYTHON_SUITES = {
    "runner-controls": ("scripts/test_landing_gate.py", "Landing", 123),
    "format-controls": ("scripts/check_format.py", "FormatControls", 5),
    "gate-runs": ("scripts/test_gate_runs.py", "GateRuns", 5),
    "gate-runs-repository": ("scripts/test_gate_runs.py", "GateRunsOnARepository", 10),
    "security-spec": ("scripts/test_security_spec.py", "SecuritySpec", 6),
    "graft-spec": ("scripts/test_graft_spec.py", "GraftSpec", 30),
    # The default GOV.07 command also compiles for two targets. Keep the
    # independent generator controls runnable on a static-only preview.
    "graft-generator": ("scripts/test_gov07_e2e.py", "Gov07UnitControls", 8, "--unit"),
    "boot-fixtures": ("scripts/test_frm01_e2e.py", "Frm01UnitTests", 8, "--unit"),
    "boot-judge": ("scripts/test_lab06_e2e.py", "Lab06UnitTests", 9, "--unit"),
    "lab10-integration": ("scripts/test_lab10_integration.py", "Lab10IntegrationUnitTests", 12, "--unit"),
    "lab04-integration": ("scripts/test_lab04_integration.py", "Lab04IntegrationUnitTests", 9, "--unit"),
    "lab11-integration": ("scripts/test_lab11_integration.py", "Lab11IntegrationUnitTests", 13, "--unit"),
    "divergences-registry": ("scripts/check_divergences.py", "DivergencesUnitTests", 8, "--unit"),
    "spec-template": ("scripts/test_spec_template.py", "SpecTemplate", 22),
    # Fast (<2s each) static/contract suites promoted into the gate under fos-gmu0o.6:
    "gov08-graph": ("scripts/test_gov08_graph.py", "Gov08GraphUnitTests", 9, "--unit"),
    "gov03-constellation": ("scripts/test_gov03_e2e.py", "Gov03UnitTests", 8, "--unit"),
    "sec01-controls": ("scripts/test_sec01_e2e.py", "Sec01UnitTests", 6, "--unit"),
    "rel02-status": ("scripts/test_rel02_e2e.py", "Rel02UnitControls", 12, "--unit"),
    "gft01-abi": ("scripts/test_gft01_e2e.py", "Gft01UnitControls", 3, "--unit"),
    "lab01-seam": ("scripts/test_lab01_e2e.py", "Lab01UnitTests", 7, "--unit"),
    "lab09-g1-fuzz": ("scripts/test_lab09_g1_e2e.py", "Lab09G1UnitTests", 3, "--unit"),
    "lab13-oracle": ("scripts/test_lab13_e2e.py", "Lab13UnitTests", 7, "--unit"),
    "lab14-contracts": ("scripts/test_lab14_e2e.py", "Lab14UnitTests", 7, "--unit"),
    "agt14-eval": ("scripts/test_agt14_e2e.py", "Agt14UnitTests", 10, "--unit"),
    # Without an engine. The weekly run has one and judges the whole qualification.
    "sta02-atlas": ("scripts/test_sta02_e2e.py", "Sta02UnitTests", 9, "--unit"),
    "bench-judge": ("scripts/test_bench_guests.py", "Judged", 13),
    # What a kept QEMU replay still proves (fos-mtuui). Slower: they write captures to a disk directory.
    "lab05-binding": ("scripts/lab05_qemu_replay.py", "Lab05BindingAndRetentionTests", 12),
    "lab05-kept-evidence": ("scripts/lab05_qemu_replay.py", "Lab05KeptEvidenceTests", 16),
}
# All five G0 obligations in PENDING_G0_OBLIGATIONS are now bound to independent
# verifiers in QUALIFIED_G0_VERIFIERS (fos-60ssf, fos-7o1s9, fos-4otap, fos-z8knu,
# fos-ov2g6). G0 stays empty while FROZEN_OBLIGATIONS keeps every due obligation.
G0 = {}

# Frozen independently of producer selection and of the remaining missing map G0.
# Every due obligation carries gate, increment, target, embedding, kind and a
# strictly positive denominator floor (min_cases >= 1).
PENDING_G0_OBLIGATIONS = {
    "NUC.01/02 differential": dict(
        gate="G0", increment="NUC.01/02", target="crates/lab/fos-refine",
        embedding="Simulated", kind="differential", min_cases=1, checker=None,
    ),
    "LAB.04 kernel oracles": dict(
        gate="G0", increment="LAB.04", target="crates/lab/fos-oracle-readiness",
        embedding="Simulated", kind="oracle", min_cases=1, checker=None,
    ),
    "LAB.09 fuzz replay": dict(
        gate="G0", increment="LAB.09", target="crates/lab/fos-fuzz",
        embedding="Simulated", kind="corpus", min_cases=1, checker=None,
    ),
    "GOV.04 G0 specifications": dict(
        gate="G0", increment="GOV.04", target="docs/spec",
        embedding="Static", kind="specifications", min_cases=1, checker=None,
    ),
    "Appendix C G0 checkers": dict(
        gate="G0", increment="GOV.02", target="registries/invariants.toml",
        embedding="Static", kind="invariants", min_cases=1, checker=None,
    ),
}

PYTHON_INCREMENTS = {
    "runner-controls": ("G0", "GOV.05"),
    "format-controls": ("G1", "GOV.05"),
    "gate-runs": ("G1", "GOV.05"),
    "gate-runs-repository": ("G1", "GOV.05"),
    "security-spec": ("G0", "SEC.01"),
    "graft-spec": ("G0", "GFT.01"),
    "graft-generator": ("G0", "GOV.07"),
    "boot-fixtures": ("G0", "FRM.01"),
    "boot-judge": ("G0", "LAB.06"),
    "lab10-integration": ("G0", "LAB.10"),
    "lab04-integration": ("G0", "LAB.04"),
    "lab11-integration": ("G0", "LAB.11"),
    "divergences-registry": ("G0", "LAB.11"),
    "spec-template": ("G0", "GOV.04"),
    "gov08-graph": ("G1", "GOV.08"),
    "gov03-constellation": ("G1", "GOV.03"),
    "sec01-controls": ("G1", "SEC.01"),
    "rel02-status": ("G1", "REL.02"),
    "gft01-abi": ("G1", "GFT.01"),
    "lab01-seam": ("G1", "LAB.01"),
    "lab09-g1-fuzz": ("G1", "LAB.09"),
    "lab13-oracle": ("G1", "LAB.13"),
    "lab14-contracts": ("G1", "LAB.14"),
    "agt14-eval": ("G1", "AGT.14"),
    "sta02-atlas": ("G1", "STA.02"),
    "bench-judge": ("G1", "LAB.08"),
    "lab05-binding": ("G1", "LAB.05"),
    "lab05-kept-evidence": ("G1", "LAB.05"),
}

FROZEN_OBLIGATIONS = {
    **{
        name: dict(
            gate=PYTHON_INCREMENTS[name][0],
            increment=PYTHON_INCREMENTS[name][1],
            target=path,
            embedding="Static",
            kind="unittest",
            min_cases=floor,
            checker="unittest",
        )
        for name, (path, _, floor, *_) in PYTHON_SUITES.items()
    },
    GOV01_LANE: dict(
        gate="G0", increment="GOV.01", target="crates/lab/fos-seam/tests/gov01_lint.rs",
        embedding="Static", kind="compile", min_cases=2, checker="gov01", producer="cargo-test",
    ),
    LAB10_LANE: dict(
        gate="G0", increment="LAB.10", target="scripts/test_lab10_e2e.py",
        embedding="Simulated+Static", kind="bounded", min_cases=28, checker="lab10",
    ),
    mir.LANE: dict(
        gate="G0", increment="GOV.09", target="crates/lab/fos-mir-gate/tests/gov09_e2e.rs",
        embedding="Static", kind="mir", min_cases=22, checker="gov09",
    ),
    mir.G2_LANE: dict(
        gate="G2", increment="GOV.09", target="scripts/test_gov09_g2_e2e.py",
        embedding="Static", kind="genmc", min_cases=16, checker="gov09-g2",
    ),
    gov02.LANE: dict(
        gate="G0", increment="GOV.02", target="crates/tools/registry-check/tests/gov02_e2e.rs",
        embedding="Static", kind="registry", min_cases=42, checker="gov02",
    ),
    agt01.LANE: dict(
        gate="G0", increment="AGT.01", target="crates/tools/nervec/tests/agt01_e2e.rs",
        embedding=agt01.EMBEDDING, kind="bindings", min_cases=23, checker="agt01",
    ),
    LAB02_LANE: dict(
        gate="G0", increment="LAB.02", target="scripts/test_lab02_e2e.py",
        embedding="Simulated", kind="seeds", min_cases=8, checker="lab02",
    ),
    "FRM.02 QEMU x86_64": dict(
        gate="G0", increment="FRM.02", target=frame.script("x86_64"),
        embedding="Native", kind="qemu-x86_64", min_cases=len(frame.CASES["x86_64"]), checker="frame",
    ),
    "FRM.03 QEMU aarch64": dict(
        gate="G0", increment="FRM.03", target=frame.script("aarch64"),
        embedding="Native", kind="qemu-aarch64", min_cases=len(frame.CASES["aarch64"]), checker="frame",
    ),
    **PENDING_G0_OBLIGATIONS,
}

STAGED_OBLIGATION_NAME = "committed tree"
STAGED_OBLIGATION = dict(
    gate="G0", increment="GOV.05", target="git:HEAD",
    embedding="Static", kind="commit", min_cases=1, checker=None,
)

# Real captured-evidence verifiers admitted for product gates.
PRODUCT_CHECKERS = frozenset({
    "unittest", "gov01", "lab10", "gov09", "gov09-g2", "gov02", "agt01", "lab02", "frame",
})
# Transport-only fixture formats. Never admitted as product verifiers.
FIXTURE_CHECKERS = frozenset({"registry", "boot", "proof"})
# Self-attestation names rejected in every mode.
FORBIDDEN_CHECKERS = frozenset({
    "self", "self-attest", "self-attestation", "attest", "claimed", "noop", "skip", "pass", "trust",
})
LOCAL_STATIC_G0_LANES = frozenset({g0_spec.OBLIGATION, g0_inv.OBLIGATION})
G0_CANARY_SCRUB = {
    g0_spec.OBLIGATION: "row=g0-specs {}",
    g0_inv.OBLIGATION: "row=g0-invariants {}",
    nuc_diff.OBLIGATION: "row=nuc-diff {}",
    lab04.OBLIGATION: "row=lab04 {}",
    lab09.OBLIGATION: "row=lab09 {}",
}


def product_g0_verifiers(*, tree="unbound", run="00000000-0000-0000-0000-000000000000", remote=None):
    """Build the five independent G0 verifiers bound to `(tree, run, remote)`."""
    rem = list(remote) if remote is not None else ["rch", "exec", "--", "cargo"]
    return {
        nuc_diff.OBLIGATION: nuc_diff.verifier_descriptor(rem, run, ROOT),
        lab04.OBLIGATION: lab04.verifier_descriptor(rem, run, ROOT),
        lab09.OBLIGATION: lab09.verifier_descriptor(rem, run, ROOT),
        g0_spec.OBLIGATION: g0_spec.verifier_descriptor(tree, run, ROOT),
        g0_inv.OBLIGATION: g0_inv.verifier_descriptor(tree, run, ROOT),
    }


# Product map of transitioned G0 verifiers (fos-60ssf, fos-7o1s9, fos-4otap,
# fos-z8knu, fos-ov2g6). Each verifier runs an independent checker with strict
# negative controls and never self-attests.
QUALIFIED_G0_VERIFIERS = product_g0_verifiers()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scenario_tree(*paths):
    """Identify selected inputs without attributing dirty bytes to HEAD."""
    tree = subprocess.check_output(["git", "write-tree"], cwd=ROOT, text=True, timeout=60).strip()
    selected = ["scripts/landing_gate.py", *paths]
    subprocess.run(["git", "ls-files", "--error-unmatch", "--", *selected], cwd=ROOT,
                   check=True, stdout=subprocess.DEVNULL, timeout=60)
    subprocess.run(["git", "diff", "--quiet", tree, "--", *selected], cwd=ROOT, check=True, timeout=60)
    return tree


def reconcile_static_events(path, cases, run, tree, target):
    """Read back one development campaign, including all negative controls."""
    rows = [decode(line) for line in path.read_text("utf-8").splitlines()]
    require(cases and len(rows) <= len(cases), "empty inventory or extra events")
    failed, seen = [], set()
    for step, ((case, spec), row) in enumerate(zip(cases.items(), rows), 1):
        code, tokens, *compiles = spec
        require(row["run"] == run and row["attempt"] == path.parent.name and row["tree"] == tree
                and row["case"] == case and row["step"] == step and type(row["step"]) is int
                and row["target"] == target and row["embedding"] == "Static"
                and re.fullmatch("[a-f0-9]{64}", row["fixture"])
                and type(row["elapsed_ms"]) is int and row["elapsed_ms"] >= 0
                and row["expected"] == code and type(row["expected"]) is int
                and row["reason"] == ",".join(tokens) and row["replay_cmd"],
                "foreign, repeated or malformed event")
        seen.add(case)
        if (row["matched"] is not True or row["leaked_canary"] is not False
                or type(row["observed"]) is not int or row["observed"] != code
                or (compiles and row["compiled"] != list(compiles[0]))):
            failed.append(case)
        require(row["first_divergence"] == (failed[0] if failed else None), "wrong first divergence")
    return failed, sorted(set(cases) - seen)


# Review cases independently of Rust source syntax. The executable must
# produce this exact set. A macro-generated test counts just like any other.
CASES = {
    "graft": ["proc_status", "proc_limits", "proc_statm", "proc_uid_map"],
    "gov02_e2e": ["gov02_e2e_harness_passes_all_cases"],
    "fos-lab": [
        "tests::simulated_clock_follows_the_shared_contract",
        "cpu::chooser::audit_tests::spin_yield_clears_after_non_spin_step_preserving_pct_depth2_priority",
        "crashpack::audit_tests::judge_exec_replay_fails_closed_on_empty_truncated_and_duplicate_boot_traces",
        "devices::audit_tests::durable_prefix_oracle_discards_unflushed_writes_on_power_loss",
        "qemu_capture::audit_tests::prefix_padded_boot_after_failure_and_non_tcg_aarch64_machine_are_rejected",
    ],
    "controls": [
        "scheduler_custody_survives_member_exit_and_blocks_early_close",
        "queued_service_samples_the_deadline_before_dispatch",
        "unfunded_or_cancelled_submissions_never_publish_a_job",
        "abandoned_service_preserves_effects_and_records_one_cleanup_fault",
        "scheduled_cleanup_stays_with_the_original_model_if_callback_replaces_backend",
        "selective_flush_loss_keeps_old_sectors_despite_a_successful_reply",
        "metered_storage_charges_once_at_dispatch_and_preserves_the_sync_point",
        "metered_streams_charge_short_transfers_and_preserve_refused_bytes",
        "metered_deadlines_and_stale_guests_fence_service_dispatch",
        "traffic_oracle_rejects_balanced_wrong_payers_and_double_retirement",
        "memory_oracle_rejects_reassigned_charges_and_early_refunds",
        "memory_limit_sweep_distinguishes_guaranteed_and_shared_capacity",
        "guest_cutoff_races_cover_local_completion_return_and_home_exit",
        "guest_cutoff_rejects_erasure_rearming_and_late_recovery",
        "guest_census_rejects_early_zero_and_balanced_home_charges",
        "home_exit_unwinds_only_outbound_guests_and_preserves_permit_faults",
        "protected_balance_follows_the_live_census_not_just_the_total",
        "abandoned_permits_spend_only_their_own_teardown_units",
        "member_exit_exposes_leaks_even_after_recovery_and_retirement",
        "metered_permit_races_cover_every_order_around_drain",
        "an_exit_after_settlement_is_clean_and_cannot_invent_a_leak",
        "distinguish_cleanup_charges_from_balanced_ordinary_spend",
        "detect_missed_grace_expiry_and_forged_refunds",
        "detect_missed_early_and_reset_cleanup_cutoffs",
        "finalizing_owner_cannot_release_but_foreign_owner_can",
        "deadline_oracle_rejects_clock_drift_and_wrong_subtree",
        "reject_priority_gain_late_deadline_and_balanced_cpu_mischarges",
        "expired_owner_or_home_fences_access_without_implying_quiescence",
        "transferred_alias_follows_home_revocation_but_receiver_owns_entry",
        "draining_preserves_existing_cleanup_rights_only",
        "reject_forged_read_lost_write_and_stale_release",
        "missing_escrow_and_double_refund_fail_on_the_bad_step",
        "balanced_charge_to_the_wrong_account_is_still_wrong",
        "early_close_cannot_hide_a_zero_cost_obligation",
        "cancel_must_reach_each_descendant_and_no_sibling",
        "empty_cost_is_not_permission_to_skip_an_obligation",
        "release_must_preserve_the_retired_generation",
        "invented_refusals_and_foreign_replies_are_observable",
        "catch_restored_rights_and_a_mutating_refusal",
        "fos_gmu0o_9_oracle_catches_first_wins_grace_lengthening_and_reserve_cut",
    ],
    "cpu": [
        "seeded_four_cpu_execution_replays_each_boundary_and_deadline",
        "virtual_time_never_reuses_the_last_tick",
        "a_cpu_that_fails_or_panics_lets_the_others_go",
        "discover_and_replay_lost_wakeup_then_verify_the_recheck",
        "actual_same_stack_reentrancy_masking_and_priority",
        "jump_to_timer_deadlines_and_fail_closed_on_invalid_replay",
        "nesting_limit_restores_the_interrupted_cpu_on_error",
        "unified_timer_io_and_cpu_wake_explore_both_orders_and_replay_exact",
        "unified_rejects_a_swapped_ready_wake_before_dispatch",
        "unified_failure_revokes_saved_handles_and_drops_pending_actions",
        "unified_single_runner_rejects_extra_concurrent_host_participant",
        "unified_foreign_thread_cannot_suspend_a_borrowed_cpu",
        "mmu_break_before_make_fences_stale_tlb_and_parks_competing_fault",
        "mmu_premature_publication_mutant_catches_stale_translation_at_access",
        "irq_nested_yield_site_saves_state_delivers_deferred_and_catches_reentrant_lock",
        "dpor_conflict_reduction_and_hostile_copy_boundary_double_fetch",
        "terminal_nmi_abandons_paired_carrier_without_running_drop",
        "nmi_child_answers_to_the_byte_in_both_programs",
        "replay_rejects_dropped_duplicated_reordered_and_foreign_seed_events",
        "bounded_preemptions_find_the_race_and_false_independence_loses_an_outcome",
        "pct_priorities_demotions_single_participant_and_early_exit",
        "pct_spin_wait_finishes_and_turn_limit_is_inconclusive",
        "pct_small_two_cpu_exhaustive_schedules_and_bound_holds",
        "pct_unified_scheduler_counts_all_participants_and_replays_mode",
    ],
    "locking": [
        "cursor_reentry_and_reverse_edges_preserve_the_outer_guard",
        "reclaim_skips_busy_tables_and_a_successful_try_is_a_leaf",
        "a_simulator_cut_preserves_the_cursor_but_parking_requires_release",
        "fos_twuo4_objects_come_before_regions_and_each_by_ascending_place",
        "nested_masks_and_interrupt_frames_protect_interrupted_guards",
        "thieves_only_try_and_never_hold_two_queues",
        "leaked_guards_stop_at_the_first_return_boundary",
    ],
    "replay": [
        "cpu_corpus_replays_the_pinned_lost_wake_in_a_fresh_process",
        "replay_rejects_reassigned_or_prematurely_refunded_scheduler_tickets",
        "replay_rejects_forged_service_results_and_recovered_bytes",
        "replay_rejects_a_balanced_traffic_charge_at_the_first_changed_step",
        "replay_rejects_a_balanced_memory_charge_on_the_wrong_owner",
        "replay_rejects_a_lost_or_shifted_guest_cutoff",
        "replay_rejects_early_guest_departure_and_changed_billing_region",
        "replay_rejects_a_balanced_teardown_refund_at_admission",
        "abandoned_permit_stops_the_binary_at_exit_without_issuing_a_trace",
        "replay_detects_a_balanced_grace_swap_at_the_first_charge",
        "object_replay_binds_the_caller_tree_and_seed_across_processes",
        "object_replay_reports_the_first_changed_event_even_if_counts_match",
        "budget_deadlines_and_cleanup_replay_across_processes",
        "replay_requires_the_selected_profile_and_exact_input",
        "verify_full_objects_corpus",
        "replay_object_schedule_by_seed_in_a_fresh_process",
        "both_profiles_exercise_all_orders_and_replay_identically",
        "report_the_first_changed_line_and_reject_incomplete_evidence",
        "pipe_real_driver_output_into_a_separate_replayer",
        "crashpack_never_grants_native_provenance_from_flags_or_generated_bytes",
        "qemu_capture_verifies_identity_restore_position_gaps_and_access_refusal",
        "qemu_minimization_rejects_same_exit_decoy_changed_oracle_and_preserves_smp_gap",
        "pct_replay_and_python_e2e_mirror_match_rust_choices_byte_for_byte",
    ],
    "fos-reference": [
        "tests::retire_the_last_generation_instead_of_wrapping_the_slot",
        "several::objects::audit_tests::overflow_pages_unsanitized_thing_and_oob_ids_fail_closed",
        "ring::tests::fos_9qmnm_a_chain_goes_on_only_after_ok",
        "ring::tests::fos_9qmnm_a_full_ring_still_takes_a_cancel",
        "ring::tests::fos_hfgw_a_poller_does_not_sleep_beside_an_entry",
        "ring::tests::fos_hfgw_a_request_reaches_an_entry_that_nobody_has_taken",
        "ring::tests::fos_ks0q_a_chain_that_is_too_long_ends_the_ring",
        "ring::tests::fos_ks0q_a_pair_has_one_winner",
        "ring::tests::fos_ks0q_a_unit_is_taken_as_a_whole_or_not_at_all",
        "ring::tests::fos_ks0q_nothing_starts_before_its_timer",
        "ring::tests::fos_mw0o_a_closed_ring_ends_all_that_it_has_taken",
        "ring::tests::fos_mw0o_each_multishot_gets_its_turn",
        "ring::tests::fos_mw0o_memory_comes_back_with_the_last_record",
        "ring::tests::fos_mw0o_new_credits_do_not_overtake_anybody",
        "ring::tests::fos_mw0o_nobody_waits_for_records_that_cannot_come",
        "ring::tests::fos_71r7_a_buffer_serves_again_only_when_it_is_given_back",
    ],
    "lifetime": [
        "fos_twuo4_a_member_that_exits_does_not_count_as_one_that_stays",
        "fos_twuo4_a_member_that_is_away_does_not_hold_up_the_others",
        "traffic_shortfalls_never_publish_partial_carves_or_charges",
        "nested_guests_charge_only_the_current_scope_up_to_u64_max",
        "memory_guarantees_are_carved_once_and_limits_are_inherited",
        "memory_pressure_never_publishes_partial_debits_or_wraps",
        "late_guest_return_cannot_erase_the_drain_cutoff",
        "guest_entry_is_funded_and_return_is_per_home_and_single_use",
        "guest_blocks_home_authority_and_cannot_erase_expiry",
        "fixed_close_funding_precedes_publication_and_rolls_up_once",
        "entry_funding_moves_atomically_without_moving_the_object",
        "funded_permits_refund_on_settlement_and_survive_expiry",
        "exit_reclaims_only_this_members_unsettled_permits_once",
        "exit_and_timer_have_distinct_first_winners",
        "cleanup_cpu_is_reserved_before_publication_and_returned_once",
        "cleanup_stops_at_the_first_exhausted_resource",
        "timed_cleanup_fences_at_the_cutoff_without_a_second_signal",
        "completed_cleanup_cannot_expire_while_waiting_for_a_child",
        "deadline_cancels_only_due_work_and_preserves_first_causes",
        "clock_boundaries_never_open_expired_work_or_wrap",
        "vector_carve_is_atomic_and_returns_only_unused_units",
        "nested_carves_cannot_restore_an_ancestor_ceiling_or_deadline",
        "expired_drain_never_fabricates_settlement_or_retirement",
        "twelve_units_and_an_aborted_reservation",
        "slot_reuse_and_revocation_do_not_resurrect_rights",
        "committed_cost_rolls_up_once_and_cancel_stays_in_its_subtree",
        "even_a_zero_cost_reservation_blocks_retirement",
        "upstream_kernel_profile_fixture_replays_on_the_reference_model",
        "fos_gmu0o_9_reference_eleven_kinds_severity_commutativity_and_grace",
    ],
    "divergences": [
        "div_asy_01_forced_finalization_at_trap_boundaries",
        "div_asy_02_user_fault_panics_region_and_kernel_panic_component_boundary",
        "div_asy_03_budget_meet_carve_escrow_and_priority_donation",
        "div_asy_04_counted_guest_of_another_region",
        "div_asy_05_resource_dimension_vector_and_timeslice_preemption",
        "div_asy_06_coarse_cx_effect_mask_and_per_object_handles",
        "div_asy_07_irq_cx_owns_no_obligations_and_only_enqueues",
        "div_asy_08_bounded_sync_kernel_finalizers_and_draining_cleanup",
    ],
    "fos-seam": [
        "tests::cancellation_after_dispatch_preserves_the_actual_outcome",
        "tests::equal_samples_are_valid_but_a_backwards_step_is_not",
        "tests::independent_pending_and_completion_vectors",
    ],
    "services": [
        "lab_polls_never_execute_a_pending_write",
        "host_poll_is_pending_until_a_real_reply_arrives",
        "cleanup_probe_detects_a_surviving_socket_copy",
        "queued_datagram_cannot_acknowledge_a_new_request",
        "lost_reply_after_dispatch_is_unknown_and_consumes_the_endpoint",
        "simulated_six_families_and_crash",
        "simulated_entropy_replays_across_chunk_boundaries_and_refusals",
        "simulated_reply_loss_consumes_the_endpoint",
        "hosted_six_families_and_file_reopen",
        "simulated_stream_distinguishes_backpressure_empty_and_eof",
        "malformed_datagrams_never_count_as_success_or_allow_a_retry",
    ],
    "registry-check": [
        "tests::workspace_lint_rejects_unsafe_probe",
        "tests::live_cargo_edges_follow_the_scaffold_policy",
        "tests::accepts_the_safe_scaffold_including_the_hosted_test_edge",
        "tests::unsafe_binary_cannot_borrow_its_library_policy",
        "tests::missing_and_retyped_targets_fail_closed",
        "tests::distinguishes_an_unknown_checker_from_an_incorrect_binding",
        "tests::duplicate_invariant_cannot_replace_an_omitted_one",
        "tests::subject_identity_includes_task_and_gate",
        "tests::checker_identity_does_not_confer_ownership",
        "tests::each_due_model_requires_its_own_owner",
        "tests::hosted_test_access_is_not_a_production_dependency",
        "tests::reference_is_independent_even_if_a_bad_policy_permits_the_edge",
        "tests::empty_or_ambiguous_requirements_never_pass",
        "tests::gov02_tests::real_workspace_registries_and_sources_pass_gov02",
        "tests::gov02_tests::g0_registry_rejects_changed_bindings_and_undeclared_facts",
        "tests::gov02_tests::wct_rejects_duplicate_id_missing_invariant_ref_and_bad_abi_source",
        "tests::gov02_tests::graft_rejects_wrong_isa_missing_dispatch_facts_and_promoted_refusals",
        "tests::gov02_tests::layouts_and_constants_trace_to_their_own_isa_observation",
        "tests::gov02_tests::fn3_enforces_exact_target_allowlist_and_per_site_ledger",
        "tests::gov02_tests::an_unsafe_site_has_the_item_that_encloses_or_follows_it",
        "tests::gov02_tests::an_unsafe_site_takes_the_id_of_the_comment_right_before_it",
        "tests::gov02_tests::layer_edges_and_proof_subjects_reject_violations_and_preserve_graft_cap_edge",
        "tests::gov02_tests::toml_parser_rejects_duplicate_keys_and_tables",
        "tests::gov02_tests::rel02_claims_rejects_missing_gate_embedding_promotion_and_stale_commit",
        "tests::gov02_tests::gov06_deps_admission_and_closure_rejects_unreviewed_transitive_tokio_and_kernel_ext",
        "tests::gov02_tests::gov09_g2_dev_tool_rows_and_genmc_record_refusal",
        "tests::gov02_tests::gov02_g1_placement_permits_mechanism_edges_confined_graft_and_lab_helpers",
        "tests::gov02_tests::gov02_g1_placement_catches_same_crate_policy_graft_and_target_only_bypasses",
        "tests::gov02_tests::gov02_g1_placement_catches_transitive_macro_and_service_undeclared_reexports",
        "tests::gov02_tests::gov02_g1_reviewed_frame_modules_and_target_specific_init_program_ownership",
        "tests::gov02_tests::sta01_perf_ledger_accepts_hosted_pl_effect_and_rejects_promotion_or_missing_barriers",
        "tests::gov02_tests::gov02_g1_invariants_appendix_c_derivation_seeded_liveness_and_missing_gate_controls",
        "tests::gov02_tests::gov05_g1_script_reachability_and_dispositions_enforces_imports_comments_orphans_and_overdue",
        "tests::gov02_tests::fos_gmu0o_3_1_boot_item_inventory_live_and_seeded_controls",
        "tests::gov02_tests::fos_gmu0o_13_page_size_literal_lint_live_and_seeded_controls",
        "boot_inventory::audit_tests::wrapped_nested_anon_const_qualified_macro_rhs_include_and_non_ascii_mod_are_observed",
        "page_size_lint::audit_tests::attr_on_const_generic_and_type_block_do_not_exempt_4k_and_casts_are_caught",
        "page_size_lint::audit_tests::cfg_test_on_const_generic_and_tuple_fn_ptr_cannot_hide_production_4k",
        "page_size_lint::audit_tests::escaped_char_literals_do_not_swallow_following_4k_literals",
        "placement::audit_tests::escaped_cfg_string_utf8_char_non_ascii_mod_generic_cfg_and_shadowed_macros_fail_closed",
        "placement::audit_tests::service_or_tool_rejects_tokio_ecosystem_imports_and_declared_deps",
        "registries::aliased_asm_tests::scan_rust_unsafe_sites_flags_aliased_asm_and_arch_glob_imports",
        "scripts_gate::audit_tests::multiline_shell_quotes_python_docstrings_utf8_rust_char_and_retired_bfs_do_not_forge_reachability",
        "tests::gov02_tests::gov06_deps_advisory_exceptions_schema_matches_advisory_audit",
    ],
}

def cargo_metadata(manifest=None):
    cmd = ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]
    if manifest is not None:
        cmd.extend(["--manifest-path", str(manifest)])
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=60)
    require(result.returncode == 0, "Cargo target discovery failed")
    return decode(result.stdout.decode())


def mir_cargo_metadata():
    return cargo_metadata(ROOT / "crates/lab/fos-mir-gate/Cargo.toml")


def mir_inventory(metadata):
    """Discover and verify every Cargo target of the isolated fos-mir-gate crate."""
    expected = {path: (*identity, None, None) for path, identity in MIR_EMPTY.items()}
    for path, (kind, name, ignored_cases) in MIR_IGNORED.items():
        expected[path] = (kind, name, None, list(ignored_cases))
    for name, (relative, _, _) in MIR_TARGETS.items():
        if name == "fos-mir-gate":
            expected[relative] = ("lib", "fos_mir_gate", name, None)
        else:
            target_name = "gov09_e2e" if name == mir.LANE else name
            expected[relative] = ("test", target_name, name, None)

    mir_root = (ROOT / "crates/lab/fos-mir-gate").resolve()
    require(Path(metadata["workspace_root"]).resolve() == mir_root,
            "foreign fos-mir-gate Cargo workspace")
    harnesses = {}
    ignored_harnesses = {}
    for package in metadata["packages"]:
        for target in package["targets"]:
            source = Path(target["src_path"]).relative_to(ROOT / "crates").as_posix()
            require(source in expected, f"unreviewed or repeated fos-mir-gate target {source}")
            kind, name, credit, ignored_cases = expected.pop(source)
            _, owner, path = source.split("/", 2)
            require((package["name"], target["kind"], target["name"]) == (owner, [kind], name)
                    and target["test"] is True and target["doctest"] is (kind == "lib"),
                    f"changed fos-mir-gate target {source}")
            stem = name.replace("-", "_")
            banner = f"{path} {stem}" if kind == "test" else f"unittests {path} {stem}"
            require(banner not in harnesses, f"ambiguous fos-mir-gate target {banner}")
            harnesses[banner] = credit
            if ignored_cases is not None:
                ignored_harnesses[banner] = ignored_cases
            if kind == "lib":
                harnesses[f"Doc-tests {stem}"] = None
    require(not expected, f"omitted fos-mir-gate targets {sorted(expected)}")
    require(Counter(x for x in harnesses.values() if x) == Counter(MIR_TARGETS.keys()),
            "incomplete fos-mir-gate target coverage")
    require(len(ignored_harnesses) == len(MIR_IGNORED),
            "incomplete fos-mir-gate ignored target coverage")
    return harnesses, ignored_harnesses


def freeze_mir():
    """Freeze reviewed test cases and source digests for every fos-mir-gate target."""
    fixtures = {}
    require(set(MIR_CASES) == set(MIR_TARGETS), "missing or unreviewed fos-mir-gate suites")
    for name, (relative, floor, embedding) in MIR_TARGETS.items():
        path = ROOT / "crates" / relative
        cases = MIR_CASES[name]
        require(len(cases) >= floor, f"missing required tests in {relative}")
        fixtures[name] = dict(embedding=embedding, fixture=sha(path), cases=cases)
    names = [case for row in fixtures.values() for case in row["cases"]]
    require(names and len(names) == len(set(names)), "empty or ambiguous fos-mir-gate inventory")
    return fixtures


def _isolated_doctests(spec):
    """Return `(suite, sources, cases)` for an isolated crate's CompileFail doctests, or None."""
    doc = spec.get("doctests")
    if not doc:
        return None
    if len(doc) == 3:
        suite, source, item = doc
        entries = ((source, item),)
    else:
        suite, entries = doc
    cases = []
    sources = []
    for source, item_spec in entries:
        sources.append(source)
        path = ROOT / "crates" / spec["root"] / source
        lines = [i for i, line in enumerate(path.read_text().splitlines(), 1)
                 if re.fullmatch(r"/// ```compile_fail(?:,E[0-9]{4})*", line)]
        if isinstance(item_spec, str):
            require(bool(lines), f"missing required compile-fail doctests in {spec['root']}/{source}")
            cases.extend(f"{source} - {item_spec} (line {i}) - compile fail" for i in lines)
        else:
            require(len(lines) == len(item_spec),
                    f"compile-fail doctest count mismatch in {spec['root']}/{source}: "
                    f"found {len(lines)}, expected {len(item_spec)}")
            cases.extend(f"{source} - {item} (line {i}) - compile fail"
                         for item, i in zip(item_spec, lines))
    require(bool(cases), f"missing required compile-fail doctests in {spec['root']}")
    return suite, tuple(sources), cases


def isolated_inventory(crate, metadata):
    """Match every Cargo target of a separate-workspace crate to its reviewed suite."""
    spec = ISOLATED[crate]
    root = (ROOT / "crates" / spec["root"]).resolve()
    require(Path(metadata["workspace_root"]).resolve() == root, f"foreign {crate} Cargo workspace")
    require(len(metadata["packages"]) == 1, f"ambiguous or empty {crate} packages")
    expected = dict(spec["targets"])
    declared_suites = [suite for _, _, suite in expected.values() if suite]
    require(len(declared_suites) == len(set(declared_suites)), f"duplicate {crate} suite registration")
    require(set(declared_suites) == set(spec["cases"]), f"missing or unreviewed {crate} suites")
    doc_suite = spec["doctests"][0] if spec.get("doctests") else None
    harnesses = {}
    seen_suites = set()
    for package in metadata["packages"]:
        require(package["name"] == crate, f"foreign {crate} package")
        for target in package["targets"]:
            source = Path(target["src_path"]).resolve().relative_to(root).as_posix()
            require(source in expected, f"unreviewed or repeated {crate} target {source}")
            kind, name, suite = expected.pop(source)
            if kind == "example":
                require(suite is None, f"example {crate} target {source} cannot claim a suite")
                require((target["kind"], target["name"], target["test"], target["doctest"])
                        == (["example"], name, False, False), f"changed {crate} target {source}")
                continue
            require((target["kind"], target["name"], target["test"], target["doctest"])
                    == ([kind], name, True, kind == "lib"), f"changed {crate} target {source}")
            stem = name.replace("-", "_")
            banner = f"{source} {stem}" if kind == "test" else f"unittests {source} {stem}"
            require(banner not in harnesses, f"ambiguous {crate} target {banner}")
            if suite is not None:
                require(suite not in seen_suites, f"duplicate {crate} suite {suite}")
                seen_suites.add(suite)
            harnesses[banner] = suite
            if kind == "lib":
                if doc_suite is not None:
                    require(doc_suite not in seen_suites and doc_suite not in spec["cases"],
                            f"duplicate {crate} doctest suite {doc_suite}")
                    seen_suites.add(doc_suite)
                harnesses[f"Doc-tests {stem}"] = doc_suite
    require(not expected, f"omitted {crate} targets {sorted(expected)}")
    want_suites = set(spec["cases"]) | ({doc_suite} if doc_suite is not None else set())
    require(seen_suites == want_suites, f"incomplete {crate} suite coverage")
    return harnesses


def expected_isolated_harnesses(crate, spec=None):
    """Derive exact Cargo banner->suite bindings from the reviewed spec, never the manifest."""
    spec = ISOLATED[crate] if spec is None else spec
    doc_suite = spec["doctests"][0] if spec.get("doctests") else None
    harnesses = {}
    seen_suites = set()
    for source, (kind, name, suite) in spec["targets"].items():
        if kind == "example":
            require(suite is None, f"example {crate} target {source} cannot claim a suite")
            continue
        stem = name.replace("-", "_")
        banner = f"{source} {stem}" if kind == "test" else f"unittests {source} {stem}"
        require(banner not in harnesses, f"duplicate {crate} target {banner}")
        if suite is not None:
            require(suite not in seen_suites, f"duplicate {crate} suite {suite}")
            seen_suites.add(suite)
        harnesses[banner] = suite
        if kind == "lib":
            if doc_suite is not None:
                require(doc_suite not in seen_suites and doc_suite not in spec["cases"],
                        f"duplicate {crate} doctest suite {doc_suite}")
                seen_suites.add(doc_suite)
            harnesses[f"Doc-tests {stem}"] = doc_suite
    return harnesses


def validate_isolated_manifest(isolated_map, *, expected_specs=None, require_all=False, commands=None):
    """Verify every isolated crate entry against the independently reviewed target inventory."""
    specs = ISOLATED if expected_specs is None else expected_specs
    require(isinstance(isolated_map, dict), "invalid isolated inventory")
    if require_all:
        missing_crates = sorted(set(specs) - set(isolated_map))
        extra_crates = sorted(set(isolated_map) - set(specs))
        require(not missing_crates and not extra_crates,
                f"isolated crate mismatch missing={missing_crates} extra={extra_crates}")
    seen_suites = set()
    for crate, entry in isolated_map.items():
        require(crate in specs, f"unreviewed isolated crate {crate}")
        require(isinstance(entry, dict) and set(entry) == {"fixtures", "harnesses"},
                f"malformed isolated entry {crate}")
        spec = specs[crate]
        fixtures, harnesses = entry["fixtures"], entry["harnesses"]
        require(isinstance(fixtures, dict) and isinstance(harnesses, dict),
                f"malformed isolated maps {crate}")
        want_harnesses = expected_isolated_harnesses(crate, spec)
        require(harnesses == want_harnesses,
                f"isolated harness mismatch for {crate}")
        doc = _isolated_doctests(spec)
        doc_suite = doc[0] if doc is not None else None
        want_suites = {suite for suite in want_harnesses.values() if suite}
        expected_suite_names = set(spec["cases"]) | ({doc_suite} if doc_suite is not None else set())
        require(set(fixtures) == want_suites and expected_suite_names == want_suites,
                f"isolated suite mismatch for {crate}")
        for suite in want_suites:
            require(suite not in seen_suites, f"duplicate isolated suite {suite}")
            seen_suites.add(suite)
            row = fixtures[suite]
            cases = row.get("cases") if isinstance(row, dict) else None
            want_embedding = "CompileFail" if suite == doc_suite else spec.get("embedding", "Static")
            want_cases = doc[2] if suite == doc_suite else spec["cases"][suite]
            require(isinstance(row, dict)
                    and row.get("embedding") == want_embedding
                    and isinstance(row.get("fixture"), str) and bool(row["fixture"])
                    and isinstance(cases, list) and bool(cases)
                    and len(cases) == len(set(cases))
                    and all(isinstance(c, str) and c for c in cases)
                    and cases == want_cases,
                    f"isolated cases mismatch for {crate}/{suite}")
        if commands is not None and require_all:
            require({f"{crate}-test", f"{crate}-clippy",
                     *(f"{crate}-{isa}-uefi-clippy" for isa in spec.get("uefi", ()))} <= set(commands),
                    f"missing isolated commands for {crate}")
    if commands is not None and require_all:
        require({WEB_CLIPPY, WEB_BUILD, WEB_LANE} <= set(commands), "missing commands of the website's kernel")
    return True


def unreviewed_workspaces(root=None):
    """Separate Cargo workspaces under crates/ that no gate row covers.

    A crate that declares its own [workspace] is invisible to the workspace
    cargo-test and clippy cells. Unless it has a reviewed row, its suites
    would never gate a landing.
    """
    crates = (root or ROOT) / "crates"
    found = set()
    for manifest in crates.rglob("Cargo.toml"):
        relative = manifest.parent.relative_to(crates)
        if any(part.startswith("target") for part in relative.parts):
            continue
        if re.search(r"(?m)^\[workspace\]", manifest.read_text()):
            found.add(relative.as_posix())
    reviewed = {"lab/fos-mir-gate", *(spec["root"] for spec in ISOLATED.values())}
    return sorted(found - reviewed)


def freeze_isolated(crate):
    """Freeze the reviewed test names and source digest of each suite."""
    spec = ISOLATED[crate]
    suites = {}
    for source, (_, _, suite) in spec["targets"].items():
        if suite:
            require(suite not in suites, f"duplicate {crate} suite {suite}")
            suites[suite] = source
    require(set(suites) == set(spec["cases"]), f"missing or unreviewed {crate} suites")
    fixtures = {}
    for suite, source in suites.items():
        cases = spec["cases"][suite]
        require(isinstance(cases, list) and bool(cases) and len(cases) == len(set(cases))
                and all(isinstance(c, str) and c for c in cases),
                f"empty or duplicate {crate} cases")
        fixtures[suite] = dict(embedding=spec.get("embedding", "Static"), cases=cases,
                               fixture=sha(ROOT / "crates" / spec["root"] / source))
    doc = _isolated_doctests(spec)
    if doc is not None:
        doc_suite, doc_sources, doc_cases = doc
        require(doc_suite not in fixtures, f"duplicate {crate} doctest suite {doc_suite}")
        if len(doc_sources) == 1:
            doc_fixture = sha(ROOT / "crates" / spec["root"] / doc_sources[0])
        else:
            doc_fixture = hashlib.sha256(
                "".join(
                    f"{src}:{sha(ROOT / 'crates' / spec['root'] / src)}\n"
                    for src in doc_sources
                ).encode()
            ).hexdigest()
        fixtures[doc_suite] = dict(embedding="CompileFail", cases=doc_cases,
                                   fixture=doc_fixture)
    return fixtures


def web_commands(remote):
    """Lint and build the website's kernel on the workers, then run the site's tests here with that build."""
    engine = ["--manifest-path", "web/engine/Cargo.toml", "--locked", "--offline", "-j", "2", "--bins",
              "--target", "wasm32-wasip1"]
    return {
        WEB_CLIPPY: remote + ["clippy", *engine, "--", "-D", "warnings"],
        WEB_BUILD: remote + ["build", *engine, "--release", "-Ztrim-paths",
                             "--config", 'profile.release.trim-paths="all"'],
        WEB_LANE: ["bun", "test", *WEB_TESTS],
    }


def isolated_commands(remote):
    """Each crate's whole test suite and clippy, on the same verified remote rails."""
    commands = {}
    for crate, spec in ISOLATED.items():
        manifest = f"crates/{spec['root']}/Cargo.toml"
        offline = [] if spec.get("network") else ["--offline"]
        common = ["--manifest-path", manifest, "--locked", *offline, "-j", "2",
                  "--config", "profile.dev.debug=0", "--config", "profile.test.debug=0"]
        commands[f"{crate}-clippy"] = remote + ["clippy", *common, "--all-targets",
                                                "--", "-D", "warnings"]
        # Tests that print rows for the report say so. `record` keeps the lines that begin with `row=`.
        rows = ["--", "--show-output"] if spec.get("rows") else []
        commands[f"{crate}-test"] = remote + ["test", *common, "--no-fail-fast", *rows]
        # The host never compiles what is behind cfg(target_os = "uefi"), so its clippy says nothing of it.
        for isa in spec.get("uefi", ()):
            commands[f"{crate}-{isa}-uefi-clippy"] = remote + [
                "clippy", "--manifest-path", manifest, "--locked", "-j", "2", "--target", isa + "-unknown-uefi",
                "-Zbuild-std=core,alloc,compiler_builtins", "-Zbuild-std-features=compiler-builtins-mem",
                "--", "-D", "warnings"]
    return commands


UNREACHABLE = re.compile(
    r"Could not resolve host|failed to resolve address|[Ff]ailed to connect to|Couldn't connect to server|"
    r"[Cc]onnection (?:refused|reset|timed out)|Timeout was reached|network failure seems to have happened")


UNFETCHED = "row=dependencies unreachable"


def networked(target):
    crate, _, lane = target.rpartition("-")
    return lane in ("clippy", "test") and ISOLATED.get(crate, {}).get("network") is True


def fetch_failed(target, log):
    """Cargo could not reach a dependency of a networked crate, so it compiled nothing: the lane did not run.

    A dependency that was reached and is wrong, and any failure after the first
    compile step, stay failures. This needs the whole log, so `record` asks and
    leaves UNFETCHED for `judge`.
    """
    return (networked(target)
            and not re.search(r"(?m)^\s*(?:Compiling|Checking|Finished|Running) ", log)
            and re.search(r"(?m)^error: failed to ", log) is not None
            and UNREACHABLE.search(log) is not None)


# Empty harnesses are still required in Cargo's output. They cannot supply
# evidence for a nonempty suite or silently gain unreviewed cases.
EMPTY = {
    "lab/fos-lab/src/main.rs": ("bin", "fos-lab"),
    "lab/fos-lab/src/bin/spark-replay.rs": ("bin", "spark-replay"),
    "lab/fos-seam-hosted/src/lib.rs": ("lib", "fos_seam_hosted"),
    "tools/registry-check/src/main.rs": ("bin", "registry-check"),
}


def inventory(metadata):
    """Match package, kind, target name, source path and test flags before launch."""
    expected = {path: (*identity, None) for path, identity in EMPTY.items()}
    docs = {}
    for name, (relative, _, embedding) in TARGETS.items():
        if embedding == "CompileFail":
            docs[relative] = name
        elif name in LIBRARIES:
            path = relative.split("/src/")[0] + "/src/lib.rs"
            expected[path] = ("lib", name.replace("-", "_"), name)
        else:
            expected[relative] = ("test", name, name)

    require(Path(metadata["workspace_root"]).resolve() == ROOT, "foreign Cargo target workspace")
    gov01.inspect(ROOT, metadata)
    harnesses = {}
    for package in metadata["packages"]:
        for target in package["targets"]:
            source = Path(target["src_path"]).relative_to(ROOT / "crates").as_posix()
            require(source in expected, f"unreviewed or repeated Cargo target {source}")
            kind, name, credit = expected.pop(source)
            _, owner, path = source.split("/", 2)
            require((package["name"], target["kind"], target["name"]) == (owner, [kind], name)
                    and target["test"] is True and target["doctest"] is (kind == "lib"),
                    f"changed Cargo target {source}")
            stem = name.replace("-", "_")
            banner = f"{path} {stem}" if kind == "test" else f"unittests {path} {stem}"
            require(banner not in harnesses, f"ambiguous Cargo target {banner}")
            harnesses[banner] = credit
            if kind == "lib":
                harnesses[f"Doc-tests {stem}"] = docs.pop(source, None)
    require(not expected and not docs, f"omitted Cargo targets {sorted(expected)} {sorted(docs)}")
    require(Counter(x for x in harnesses.values() if x) == Counter(TARGETS.keys()),
            "incomplete Cargo target coverage")
    return harnesses


def freeze():
    """Require the reviewed binary cases and bind compile-fail source coordinates."""
    fixtures = {}
    require(set(CASES) == {name for name, row in TARGETS.items() if row[2] != "CompileFail"},
            "missing or unreviewed test suites")
    for name, (relative, floor, embedding) in TARGETS.items():
        path = ROOT / "crates" / relative
        if embedding == "CompileFail":
            source = path.read_text()
            cases = [f"crates/{relative} - {name} (line {i}) - compile fail"
                     for i, line in enumerate(source.splitlines(), 1)
                     # Lifetime errors can lack a numbered rustc diagnostic.
                     if re.fullmatch(r"/// ```compile_fail(?:,E[0-9]{4})*", line)]
        else:
            cases = CASES[name]
        require(len(cases) >= floor, f"missing required tests in {relative}")
        fixtures[name] = dict(embedding=embedding, fixture=sha(path), cases=cases)
    names = [case for row in fixtures.values() for case in row["cases"]]
    require(names and len(names) == len(set(names)), "empty or ambiguous test inventory")
    return fixtures


def freeze_python():
    fixtures = {}
    for name, (relative, suite, floor, *_) in PYTHON_SUITES.items():
        path = ROOT / relative
        module = ast.parse(path.read_text(), filename=relative)
        classes = [c for c in module.body if isinstance(c, ast.ClassDef) and c.name == suite]
        require(len(classes) == 1, f"missing or ambiguous suite in {relative}")
        cases = [f.name for f in classes[0].body
                 if isinstance(f, ast.FunctionDef) and f.name.startswith("test_")]
        require(len(cases) >= floor and len(set(cases)) == len(cases),
                f"missing or duplicate controls in {relative}")
        fixtures[name] = dict(embedding="Static", fixture=sha(path), suite=suite, cases=cases)
    return fixtures


def verdict(results):
    require(bool(results) and all(s in (PASS, FAIL, MISSING) for s in results), "bad verdicts")
    return 1 if FAIL in results else 2 if MISSING in results else 0


def coverage(outcomes, expected, percent):
    """Judge an aggregate separately from its individually required examples."""
    require(0 < expected and len(outcomes) <= expected and 0 < percent <= 100,
            "invalid coverage denominator")
    require(set(outcomes) <= {"pass", "miss", "failure", "regression", "unrun"},
            "unknown coverage result")
    if "failure" in outcomes or "regression" in outcomes:
        return FAIL
    if len(outcomes) < expected or "unrun" in outcomes:
        return MISSING
    return PASS if outcomes.count("pass") * 100 >= expected * percent else FAIL


def web_cases(source):
    """The names by which bun reports a file's tests. All of them are plain text there, so none can come or go unseen."""
    cases, group, groups = [], "", 0
    for line in source.splitlines():
        if line == "});":
            group = ""
        elif found := re.fullmatch(r'describe\("([^"\\]+)", \(\) => \{', line):
            group, groups = found[1] + " > ", groups + 1
        elif found := re.match(r'\s*test\("([^"\\]+)", ', line):
            cases.append(group + found[1])
    calls = re.findall(r"(?<![.\w])(?:describe|it|test)(?:\.\w+)*\(", source)
    require(len(calls) == len(cases) + groups, "a test of the website without a plain name")
    return cases


def freeze_web():
    fixtures = {}
    for name, floor in WEB_TESTS.items():
        path = ROOT / "web" / name
        cases = web_cases(path.read_text())
        require(len(cases) >= floor and len(set(cases)) == len(cases), f"missing or duplicate tests in web/{name}")
        fixtures[name] = dict(embedding="Hosted", fixture=sha(path), cases=cases)
    return fixtures


def web_older():
    """The programs in web/engine that were made of other sources than these. `web/engine/build.sh` notes in built.json
    what it made them of. Their bytes do not say it: two workers give the same code in another order."""
    kept = decode((ROOT / "web/engine/built.json").read_text())
    require(isinstance(kept, dict) and set(kept) == {"sources", *WEB_PROGRAMS}, "web/engine/built.json is not whole")
    sources = subprocess.check_output(["bash", "web/engine/build.sh", "--sources"], cwd=ROOT, text=True, timeout=60)
    return [name for name in WEB_PROGRAMS
            if (kept["sources"], kept[name]) != (sources.strip(), sha(ROOT / f"web/engine/{name}.wasm"))]


def exported_files():
    files = {}
    for path in ROOT.rglob("*"):
        require(not path.is_symlink(), f"unsupported symlink {path}")
        if path.is_file():
            files[path.relative_to(ROOT).as_posix()] = [sha(path), path.stat().st_size,
                                                       bool(path.stat().st_mode & 0o111)]
    return files


# The bytes for which shell_words 1.1.1 quotes a word. RCH 2.1.45 hashes the command it ran as
# shell_words::join of the argv after `--` (hook.rs, join_exec_command).
SHELL_SPECIAL = frozenset("|&;<>()$`\\\" \t*?[#~=%'\n")


def shell_join(argv):
    """The command line whose SHA-256 an RCH receipt carries. A word holding any special byte is
    single-quoted, with an embedded quote written '\\''; an empty word is ''."""
    def quote(word):
        if not word:
            return "''"
        if SHELL_SPECIAL.isdisjoint(word):
            return word
        return "'" + word.replace("'", "'\\''") + "'"
    return " ".join(quote(word) for word in argv)


def verify_source(log, command, expected):
    # The short overlay receipt identifies the base tree. Only the full worker
    # manifest tells us which bytes, including staged additions, were tested.
    lines = re.findall(r"(?m)^\[RCH\] source content receipt: (.+)$", log)
    if not lines:
        return False
    require(len(lines) == 1, "multiple worker receipts")
    receipt = decode(lines[0])
    digest = receipt.pop("receipt_root")
    encoded = json.dumps(receipt, ensure_ascii=False, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == digest, "damaged worker receipt")
    # Python considers False == 0 and True == 1. A digest authenticates
    # neither the field types nor our interpretation of them.
    require(receipt["schema"] == "rch.source_content_receipt.v1"
            and type(receipt["root_count"]) is int and isinstance(receipt["roots"], list)
            and receipt["root_count"] == len(receipt["roots"]) == 1
            and type(receipt["command_exit_code"]) is int
            and receipt["command_exit_code"] == 0, "wrong worker subject")
    workers = re.findall(r"(?m)^\[RCH\] remote (\S+) \([\d.]+s\)$", log)
    require(workers == [receipt["worker_id"]], "remote worker mismatch")
    cargo = shell_join(command[command.index("--") + 1:])
    require(receipt["command_sha256"] == hashlib.sha256(cargo.encode()).hexdigest(),
            "foreign Cargo command")
    root = receipt["roots"][0]
    files = {f["path"]: [f["sha256"], f["byte_count"], f["executable"]] for f in root["files"]}
    require(root["is_primary"] is True and type(root["file_count"]) is int
            and len(files) == root["file_count"] == len(root["files"])
            and all(type(size) is int and type(executable) is bool
                    for _, size, executable in files.values())
            and files == expected, "worker source does not match exported snapshot")
    return True


def linux_probes(log, cases):
    rows = re.findall(r"(?m)^source=Linux isa=(x86_64|aarch64) case=(\w+) step=([01]) "
                      r"expected=(\w+) observed=(\w+) errno=(None|Some\(\d+\)) writes=0$", log)
    if len({row[0] for row in rows}) != 1:
        return False
    observed = [(case, step, expected, actual, errno != "None")
                for _, case, step, expected, actual, errno in rows]
    required = [(case, step, value, value, step == "1") for case in cases
                for step, value in (("0", "one_byte"), ("1", "not_found"))]
    return bool(required) and Counter(observed) == Counter(required)


def seam_vectors(log):
    """Independently require both pending polls and the terminal effect count."""
    outcomes = {
        "ready": "Ok(7)/1", "oversize": "Err(Exhausted)/0",
        "cancel_pending": "Err(Cancelled)/0", "cancel_oversize": "Err(Cancelled)/0",
        "cancel_after_effect": "Ok(7)/1", "lost_reply": "Err(Unknown)/1",
    }
    rows = [line for line in log.splitlines() if line.startswith("row=seam ")]
    expected = {f"row=seam case={case} step={step} expected={value}": value
                for case, outcome in outcomes.items()
                for step, value in enumerate(("pending/0", "pending/0", outcome))}
    for row in rows:
        key, _, observed = row.partition(" observed=")
        if key in expected and observed and observed != expected[key]:
            return FAIL
    exact = [f"{key} observed={value}" for key, value in expected.items()]
    return PASS if rows == exact else MISSING


def service_steps():
    families = dict(clock="monotone", entropy="filled", storage="eof",
                    network="roundtrip", process="exited", ipc="consumed")
    wanted = {(origin, case): [state] for origin in ("Hosted", "Simulated")
              for case, state in families.items()}
    wanted["Hosted", "storage"].append("reopened")
    wanted["Hosted", "queued"] = ["released", "released"]
    wanted["Hosted", "probe"] = ["retained", "released", "extra_request", "extra_request"]
    wanted["Hosted", "lost_reply"] = ["unknown", "consumed"]
    for case, state in (("cancel_before", "cancelled"), ("cancel_after", "reply"),
                        ("reply_first", "reply"), ("cancel_malformed", "unknown")):
        wanted["Hosted", case] = ["pending", state, "released"]
    return {(origin, case, i): state for (origin, case), states in wanted.items()
            for i, state in enumerate(states)}


def service_observations(log, platform):
    """Separate both origins even though libtest runs them in one executable."""
    wanted, seen, faults, status = service_steps(), {}, {}, PASS
    # Match the producer's canonical step spelling without converting an
    # arbitrary worker-supplied decimal to an integer.
    steps = {str(step): step for _, _, step in wanted}
    for line in log.splitlines():
        if not line.startswith("row=service "):
            continue
        row = re.fullmatch(r"row=service os=(\w+) origin=(\w+) case=(\w+) step=(\d+) "
                           r"expected=(\w+) observed=(\w+)", line)
        if not row or row[1] != platform:
            if status != FAIL:
                status = MISSING
            continue
        if row[4] not in steps:
            status = FAIL
            continue
        step = steps[row[4]]
        key = row[2], row[3], step
        if key not in wanted:
            status = FAIL
            continue
        if key in seen:
            faults.setdefault(key, "duplicate step")
            status = FAIL
            continue
        # Tests may finish in either order. Steps within a case may not.
        if step and (row[2], row[3], step - 1) not in seen and status != FAIL:
            status = MISSING
        seen[key] = row[6]
        if row[5] != wanted[key]:
            faults[key] = "foreign expectation"
            status = FAIL
        elif row[6] != wanted[key]:
            faults[key] = "unexpected observation"
            status = FAIL
    if status == PASS and seen.keys() != wanted.keys():
        status = MISSING
    return status, seen, faults


def service_vectors(log, platform):
    return service_observations(log, platform)[0]


GOV02_CLEAN = gov02.CLEAN
GOV02_CASES = gov02.CASES
gov02_diagnostic = gov02.diagnostic


def gov02_vectors(log, base, overlay, interrupted=False):
    lines = [line for line in log.splitlines() if line.startswith("row=gov02")]
    # The runner may have cut the last JSON line in half. Earlier complete
    # observations still count against the full frozen denominator.
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    count = len(GOV02_CASES)
    if not count or not lines or not base:
        return MISSING
    # A timeout or missing case cannot erase an already observed rejection
    # failure. Identify each result by step, independently of gaps in the log.
    try:
        summary = None
        if lines[-1].startswith("row=gov02-summary "):
            summary = decode(lines.pop().partition(" ")[2])
            if not isinstance(summary, dict):
                return FAIL
        if not lines or not lines[0].startswith("row=gov02 "):
            return MISSING
        first = decode(lines[0].partition(" ")[2])
        if not isinstance(first, dict):
            return FAIL
        anchor = summary if summary is not None else first
        source = anchor["tree"]
        if not isinstance(source, str):
            return FAIL
        if not re.fullmatch(re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else ""), source):
            return MISSING
        run = str(uuid.UUID(anchor["run"]))
        attempt = anchor["attempt"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return FAIL
    replay = gov02.REPLAY
    if summary is not None and summary != dict(
            run=run, attempt=attempt, tree=source, embedding="Static", expected=count,
            passed=count, failed=[], unrun=[], duplicates=[], foreign=[],
            events="events.jsonl", replay_cmd=replay):
        return FAIL
    complete = summary is not None and len(lines) == count
    seen_steps = set()
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov02 "):
            return FAIL
        try:
            event = first if position == 1 else decode(line.partition(" ")[2])
            if not isinstance(event, dict):
                return FAIL
            if event.get("leaked_canary") is not False:
                return FAIL
            step = event["step"]
            if type(step) is not int or not 1 <= step <= count or step in seen_steps:
                complete = False
                continue
            seen_steps.add(step)
            case, code, fields = GOV02_CASES[step - 1]
            want_compiled = case in gov02.COMPILED_CASES
            fixture = event["fixture"]
            elapsed_ms = event["elapsed_ms"]
            expected = event["expected"]
            observed = event["observed"]
            compiled = event["compiled"]
            diagnostic = event["diagnostic"]
            matched = event["matched"]
            first_divergence = event["first_divergence"]
            ev_attempt = event["attempt"]
            ev_run = event["run"]
            ev_tree = event["tree"]
            ev_target = event["target"]
            ev_embedding = event["embedding"]
            ev_case = event["case"]
            ev_replay = event["replay_cmd"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return FAIL
        if (not isinstance(attempt, str) or not attempt or ev_attempt != attempt
                or ev_run != run or ev_tree != source
                or ev_target != "registry-check" or ev_embedding != "Static"
                or ev_case != case
                or ev_replay != replay or not isinstance(fixture, str)
                or not re.fullmatch("[a-f0-9]{64}", fixture)
                or type(elapsed_ms) is not int or elapsed_ms < 0):
            complete = False
            continue
        complete &= position == step
        if (type(expected) is not int or type(observed) is not int
                or type(compiled) is not bool or compiled is not want_compiled
                or expected != code or observed != code
                or diagnostic != gov02_diagnostic(code, fields)
                or matched is not True or first_divergence is not None):
            return FAIL
    return PASS if complete else MISSING


def tests(log, rc, fixtures, harnesses, base=None, overlay=False, *, service_os="linux",
          ignored_harnesses=None, aggregate="cargo-test"):
    # Cargo runs the harnesses serially but RCH multiplexes two streams.
    # Pair stderr banners with stdout result blocks by ordinal, never proximity.
    ignored_map = ignored_harnesses or {}
    banners = []
    blocks = []
    current = None
    malformed = False
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    failed = rc != 0 and not interrupted
    for raw in log.splitlines():
        line = raw.strip()
        if service_os == "macos" and re.fullmatch(
                r"row=exec os=macos arch=arm64 target=services sha256=[a-f0-9]{64}", line):
            banners.append("direct services")
        elif line.startswith("Doc-tests "):
            banners.append(line)
        elif line.startswith("Running "):
            match = re.fullmatch(r"Running (.+) \(.*/([\w-]+)-[0-9a-f]+\)", line)
            banners.append(" ".join(match.groups()) if match else "?")
        elif start := re.fullmatch(r"running (\d+) tests?", line):
            malformed |= current is not None
            current = (start[1], [])
        elif case := re.fullmatch(r"test (.+) \.\.\. (ok|FAILED|ignored.*)", line):
            failed |= case[2] == "FAILED"
            if current is None:
                malformed = True
            else:
                current[1].append((case[1], case[2]))
        elif line.startswith("test result: "):
            failed |= line.startswith("test result: FAILED.")
            total = re.match(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; "
                             r"0 measured; 0 filtered out;", line)
            if current is None:
                malformed = True
            else:
                count, cases = current
                passed_n = total[1] if total is not None else None
                ignored_n = total[2] if total is not None else None
                blocks.append((cases, count, passed_n, ignored_n))
                current = None

    terminal = rc == 0 and len(re.findall(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)) == 1
    complete = (terminal and current is None and not malformed and len(blocks) == len(banners)
                and Counter(banners) == Counter(harnesses.keys()))
    results = dict.fromkeys(fixtures, MISSING)
    for banner, (cases, count, passed_n, ignored_n) in zip(banners, blocks):
        if banner not in harnesses:
            continue
        name = harnesses[banner]
        names = [case for case, _ in cases]
        counted_ok = (passed_n is not None and ignored_n == "0"
                      and passed_n == count == str(len(cases)))
        if any(status == "FAILED" for _, status in cases) or len(names) != len(set(names)):
            failed = True
            if name:
                results[name] = FAIL
        elif banner in ignored_map:
            expected_ignored = ignored_map[banner]
            ignored_ok = (passed_n == "0" and ignored_n == count == str(len(cases))
                          and all(s.startswith("ignored") for _, s in cases)
                          and Counter(names) == Counter(expected_ignored))
            if not ignored_ok:
                malformed = True
        elif not name:
            if names or not counted_ok:
                malformed = True
        elif (complete and counted_ok and names and all(s == "ok" for _, s in cases)
              and Counter(names) == Counter(fixtures[name]["cases"])):
            results[name] = PASS
    if malformed:
        for name, verdict in list(results.items()):
            if verdict == PASS:
                results[name] = MISSING
    if results.get("graft") == PASS and not linux_probes(log, fixtures["graft"]["cases"]):
        results["graft"] = MISSING
    # A completed counterexample survives a later interruption. Individual
    # rows can never upgrade a missing or failed Cargo harness to a pass.
    for name, check in (
        ("services", lambda: service_vectors(log, service_os)),
        ("fos-seam", lambda: seam_vectors(log)),
        ("gov02_e2e", lambda: gov02_vectors(log, base, overlay, interrupted=rc is None)),
    ):
        if name in results:
            evidence = check()
            if results[name] == PASS or evidence == FAIL:
                results[name] = evidence
            failed |= evidence == FAIL
    passed = complete and not malformed and results and all(v == PASS for v in results.values())
    results[aggregate] = FAIL if failed else PASS if passed else MISSING
    return results


UNIT_RESULT = re.compile(
    r"^(test_\w+) \(__main__\.(\w+)(?:\.\1)?\) \.\.\. (ok|FAIL|ERROR|unexpected success)$",
    re.MULTILINE)


def python_controls(fixture, log):
    """A terminal failure of a required method survives a later interruption."""
    suite, required = fixture["suite"], fixture["cases"]
    methods = UNIT_RESULT.findall(log)
    if any(owner == suite and name in required and status != "ok"
           for name, owner, status in methods):
        return FAIL
    totals = re.findall(r"(?m)^Ran (\d+) tests? in ", log)
    expected = [(name, suite, "ok") for name in required]
    if (required and Counter(methods) == Counter(expected) and totals == [str(len(required))]
            and log.rstrip().endswith("\nOK")):
        return PASS
    return MISSING


def freeze_obligations(obligations=None, *, staged=False):
    """Freeze due obligations independently of producer selection or missing-cell maps."""
    source = FROZEN_OBLIGATIONS if obligations is None else obligations
    require(isinstance(source, dict) and bool(source), "empty obligation inventory")
    frozen = {}
    for name, ob in source.items():
        require(isinstance(name, str) and bool(name) and name != STAGED_OBLIGATION_NAME,
                f"invalid obligation name {name!r}")
        require(isinstance(ob, dict), f"malformed obligation {name}")
        for field in ("gate", "increment", "target", "embedding", "kind"):
            require(isinstance(ob.get(field), str) and bool(ob[field]),
                    f"missing {field} for obligation {name}")
        require(type(ob.get("min_cases")) is int and ob["min_cases"] >= 1,
                f"non-positive denominator for obligation {name}")
        frozen[name] = {
            field: ob[field]
            for field in ("gate", "increment", "target", "embedding", "kind", "min_cases")
        }
        if ob.get("checker") is not None:
            require(isinstance(ob["checker"], str) and bool(ob["checker"]),
                    f"invalid pinned checker for obligation {name}")
            frozen[name]["checker"] = ob["checker"]
        if ob.get("producer") is not None:
            require(isinstance(ob["producer"], str) and bool(ob["producer"]),
                    f"invalid producer for obligation {name}")
            frozen[name]["producer"] = ob["producer"]
    if staged:
        frozen[STAGED_OBLIGATION_NAME] = {
            field: STAGED_OBLIGATION[field]
            for field in ("gate", "increment", "target", "embedding", "kind", "min_cases")
        }
    return frozen


def _validate_transition_verifier(name, ob, verifier, *, mode):
    require(isinstance(verifier, dict), f"malformed verifier for {name}")
    require(verifier.get("obligation") == name, f"verifier bound to wrong obligation for {name}")
    checker = verifier.get("checker")
    require(isinstance(checker, str) and bool(checker), f"missing checker identity for {name}")
    require(checker.lower() not in FORBIDDEN_CHECKERS, f"self-attestation checker rejected for {name}")
    require(mode == "fixture" or checker not in FIXTURE_CHECKERS,
            f"fixture checker not admitted for product {name}")
    require(checker not in PRODUCT_CHECKERS, f"transition verifier cannot borrow checker {checker} for {name}")
    require(callable(verifier.get("judge")), f"missing captured-evidence verifier callable for {name}")
    for field in ("gate", "increment", "target", "embedding", "kind"):
        require(verifier.get(field) == ob[field], f"verifier {field} mismatch for {name}")
    require(type(verifier.get("min_cases")) is int and verifier["min_cases"] == ob["min_cases"],
            f"verifier denominator mismatch for {name}")
    fixture = verifier.get("fixture")
    require(isinstance(fixture, str) and bool(fixture), f"missing verifier fixture digest for {name}")
    cases = verifier.get("cases")
    require(isinstance(cases, list) and len(cases) >= ob["min_cases"]
            and len(cases) == len(set(cases)) and all(isinstance(c, str) and c for c in cases),
            f"invalid verifier cases for {name}")
    producer = verifier.get("producer", name)
    require(isinstance(producer, str) and bool(producer), f"invalid verifier producer for {name}")
    return checker, producer


def partition_obligations(obligations, lanes, commands, *, staged=False, missing=None,
                          verifiers=None, mode="committed", require_commands=False):
    """Verify exhaustive, disjoint coverage of frozen obligations across qualified and missing cells."""
    require(mode in ("committed", "staged", "fixture"), "invalid gate mode")
    if mode != "fixture":
        require(staged == (mode == "staged"), "staged mode mismatch")
    frozen = freeze_obligations(obligations, staged=False)
    missing_map = G0 if missing is None else missing
    verifier_map = product_g0_verifiers() if verifiers is None else verifiers
    require(isinstance(lanes, dict) and isinstance(commands, dict), "invalid subject inventory")
    require(isinstance(missing_map, dict) and isinstance(verifier_map, dict), "invalid partition inputs")

    # Reject renamed or phantom entries in either half of the partition.
    unknown_missing = sorted(set(missing_map) - set(frozen))
    unknown_verifiers = sorted(set(verifier_map) - set(frozen))
    require(not unknown_missing, f"invalid subject inventory: renamed or unknown missing cells {unknown_missing}")
    require(not unknown_verifiers, f"invalid subject inventory: unknown verifiers {unknown_verifiers}")
    overlap = sorted(set(missing_map) & set(verifier_map))
    require(not overlap, f"invalid subject inventory: obligation both missing and qualified {overlap}")

    expected_keys = set(frozen) | ({STAGED_OBLIGATION_NAME} if staged else set())
    omitted = sorted(expected_keys - set(lanes))
    unexpected = sorted(set(lanes) - expected_keys)
    require(not omitted and not unexpected,
            f"invalid subject inventory: omitted={omitted} unexpected={unexpected}")

    if staged:
        row = lanes[STAGED_OBLIGATION_NAME]
        require(isinstance(row, dict) and row.get("checker") is None
                and row.get("fixture") is None and row.get("cases") == []
                and row.get("embedding") == STAGED_OBLIGATION["embedding"]
                and row.get("kind") == STAGED_OBLIGATION["kind"]
                and row.get("gate") == STAGED_OBLIGATION["gate"]
                and row.get("increment") == STAGED_OBLIGATION["increment"]
                and row.get("target") == STAGED_OBLIGATION["target"]
                and row.get("min_cases") == STAGED_OBLIGATION["min_cases"]
                and STAGED_OBLIGATION_NAME not in commands,
                "invalid subject inventory: committed tree blocker altered")

    qualified, unverified = set(), set()
    producer_owners = {}
    for name, ob in frozen.items():
        row = lanes[name]
        require(isinstance(row, dict), f"invalid subject inventory: malformed row {name}")
        for field in ("gate", "increment", "target", "embedding", "kind"):
            require(row.get(field) == ob[field],
                    f"invalid subject inventory: {name} changed {field}")
        require(type(row.get("min_cases")) is int and row["min_cases"] == ob["min_cases"],
                f"invalid subject inventory: {name} changed min_cases")
        checker = row.get("checker")
        if checker is None:
            require(name in missing_map,
                    f"invalid subject inventory: unlisted missing obligation {name}")
            require(tuple(missing_map[name]) == (ob["embedding"], ob["kind"]),
                    f"invalid subject inventory: missing obligation mismatch {name}")
            require(row.get("fixture") is None and row.get("cases") == [],
                    f"invalid subject inventory: missing obligation carries evidence {name}")
            require(name not in commands, f"unverified G0 producer {name}")
            unverified.add(name)
        else:
            require(name not in missing_map,
                    f"invalid subject inventory: qualified obligation still in missing map {name}")
            require(isinstance(checker, str) and bool(checker),
                    f"invalid subject inventory: invalid checker for {name}")
            require(checker.lower() not in FORBIDDEN_CHECKERS,
                    f"invalid subject inventory: self-attestation checker {checker} for {name}")
            require(mode == "fixture" or checker not in FIXTURE_CHECKERS,
                    f"invalid subject inventory: fixture checker {checker} rejected for {name}")
            if ob.get("checker") is not None:
                require(checker == ob["checker"],
                        f"invalid subject inventory: wrong checker {checker} for {name}")
                producer = ob.get("producer", name)
                if producer != name:
                    require(name not in commands, f"duplicate producer for {name}")
            else:
                require(name in verifier_map,
                        f"invalid subject inventory: unqualified producer for {name}")
                want_checker, producer = _validate_transition_verifier(
                    name, ob, verifier_map[name], mode=mode)
                require(checker == want_checker,
                        f"invalid subject inventory: forged checker {checker} for {name}")
                if producer != name:
                    require(name not in commands, f"duplicate producer for {name}")
            cases = row.get("cases")
            require(isinstance(cases, list) and len(cases) >= ob["min_cases"]
                    and len(cases) == len(set(cases))
                    and all(isinstance(c, str) and c for c in cases),
                    f"invalid subject inventory: invalid denominator for {name}")
            require(isinstance(row.get("fixture"), str) and bool(row["fixture"]),
                    f"invalid subject inventory: missing fixture for {name}")
            if producer in producer_owners:
                raise ValueError(
                    f"duplicate producer {producer} for {producer_owners[producer]} and {name}")
            producer_owners[producer] = name
            if require_commands:
                require(producer in commands, f"missing producer command {producer} for {name}")
                if name == LAB02_LANE:
                    require(LAB02_BUILD in commands, f"missing build producer {LAB02_BUILD}")
                elif name == mir.G2_LANE:
                    require(G2_BUILD in commands, f"missing build producer {G2_BUILD}")
                elif name in frame.LANES:
                    build_cmd = "efi-" + frame.LANES[name]
                    require(build_cmd in commands, f"missing build producer {build_cmd}")
            qualified.add(name)

    require(qualified | unverified == set(frozen) and not (qualified & unverified),
            "invalid subject inventory: non-disjoint or incomplete obligation partition")
    return dict(
        qualified=sorted(qualified),
        missing=sorted(unverified),
        denominator=len(frozen),
        staged_blocked=bool(staged),
    )


def _attach_obligation(name, row, obligations=FROZEN_OBLIGATIONS):
    ob = obligations[name]
    return dict(
        row,
        gate=ob["gate"],
        increment=ob["increment"],
        target=ob["target"],
        min_cases=ob["min_cases"],
    )


def subjects(staged, *, missing=None, verifiers=None, mode=None):
    missing_map = G0 if missing is None else missing
    verifier_map = product_g0_verifiers() if verifiers is None else verifiers
    effective_mode = ("staged" if staged else "committed") if mode is None else mode
    rows = freeze_python()
    for name, row in list(rows.items()):
        row["checker"] = "unittest"
        row["kind"] = "unittest"
        rows[name] = _attach_obligation(name, row)
    rows[GOV01_LANE] = _attach_obligation(
        GOV01_LANE,
        dict(embedding="Static", kind="compile", checker="gov01",
             fixture=sha(ROOT / "scripts/gov01_scaffold.py"), cases=["safe", "unsafe"]),
    )
    cases = [case for case, _, _ in lab10.FROZEN_CASES]
    require(len(cases) == 28 and cases == list(LAB10_FAULTS), "LAB.10 inventory mismatch")
    rows[LAB10_LANE] = _attach_obligation(
        LAB10_LANE,
        dict(embedding="Simulated+Static", kind="bounded", checker="lab10",
             fixture=sha(ROOT / "scripts/test_lab10_e2e.py"), cases=cases),
    )
    cases = [case for case, _, _ in mir.CASES]
    require(len(set(cases)) == len(cases) == 22 and cases == list(mir_fixtures.CASES),
            "GOV.09 case inventory mismatch")
    g1_cases = [case for case, _, _ in mir.G1_CASES]
    require(len(set(g1_cases)) == len(g1_cases) == 19 and g1_cases == list(mir_g1_fixtures.CASES),
            "GOV.09 G1 case inventory mismatch")
    g2_cases = [case for case, _, _ in mir.G2_CASES]
    require(len(set(g2_cases)) == len(g2_cases) == 16 and g2_cases == list(mir_g2_fixtures.CASES),
            "GOV.09 G2 case inventory mismatch")
    rows[mir.LANE] = _attach_obligation(
        mir.LANE,
        dict(embedding="Static", kind="mir", checker="gov09",
             fixture=sha(ROOT / "scripts/test_gov09_e2e.py"), cases=cases),
    )
    rows[mir.G2_LANE] = _attach_obligation(
        mir.G2_LANE,
        dict(embedding="Static", kind="genmc", checker="gov09-g2",
             fixture=sha(ROOT / "scripts/test_gov09_g2_e2e.py"), cases=g2_cases),
    )
    gov02_cases = [case for case, _, _ in gov02.CASES]
    require(len(set(gov02_cases)) == len(gov02_cases) == 58
            and gov02_cases == list(gov02_fixtures.CASES),
            "GOV.02 case inventory mismatch")
    rows[gov02.LANE] = _attach_obligation(
        gov02.LANE,
        dict(embedding="Static", kind="registry", checker="gov02",
             fixture=sha(ROOT / "scripts/test_gov02_e2e.py"), cases=gov02_cases),
    )
    agt01_cases = [case for case, _, _ in agt01.CASES]
    require(len(set(agt01_cases)) == len(agt01_cases) == 23
            and agt01_cases == list(agt01_fixtures.FROZEN_CASES),
            "AGT.01 case inventory mismatch")
    rows[agt01.LANE] = _attach_obligation(
        agt01.LANE,
        dict(embedding=agt01.EMBEDDING, kind="bindings", checker="agt01",
             fixture=sha(ROOT / "scripts/test_agt01_e2e.py"), cases=agt01_cases),
    )
    rows[LAB02_LANE] = _attach_obligation(
        LAB02_LANE,
        dict(embedding="Simulated", kind="seeds", checker="lab02",
             fixture=sha(ROOT / "scripts/test_lab02_e2e.py"),
             cases=[f"objects-v1/{slot}" for slot in range(8)]),
    )
    for name, arch in frame.LANES.items():
        rows[name] = _attach_obligation(
            name,
            dict(embedding="Native", kind="qemu-" + arch, checker="frame",
                 fixture=sha(ROOT / frame.script(arch)), cases=[c[0] for c in frame.CASES[arch]]),
        )
    for name, ob in PENDING_G0_OBLIGATIONS.items():
        require(name not in rows, "G0 obligation shadows an available command")
        in_missing = name in missing_map
        in_verifiers = name in verifier_map
        require(not (in_missing and in_verifiers),
                f"invalid subject inventory: obligation both missing and qualified {name}")
        if in_missing:
            embedding, kind = missing_map[name]
            rows[name] = _attach_obligation(
                name,
                dict(embedding=embedding, kind=kind, checker=None, fixture=None, cases=[]),
            )
        elif in_verifiers:
            verifier = verifier_map[name]
            checker, _ = _validate_transition_verifier(name, ob, verifier, mode=effective_mode)
            rows[name] = _attach_obligation(
                name,
                dict(embedding=verifier["embedding"], kind=verifier["kind"], checker=checker,
                     fixture=verifier["fixture"], cases=list(verifier["cases"])),
            )
        else:
            raise ValueError(f"invalid subject inventory: omitted obligation {name}")
    if staged:
        rows[STAGED_OBLIGATION_NAME] = dict(
            gate=STAGED_OBLIGATION["gate"],
            increment=STAGED_OBLIGATION["increment"],
            target=STAGED_OBLIGATION["target"],
            embedding=STAGED_OBLIGATION["embedding"],
            kind=STAGED_OBLIGATION["kind"],
            min_cases=STAGED_OBLIGATION["min_cases"],
            checker=None,
            fixture=None,
            cases=[],
        )
    partition_obligations(
        FROZEN_OBLIGATIONS, rows, {}, staged=staged,
        missing=missing_map, verifiers=verifier_map, mode=effective_mode,
    )
    return rows


def non_cargo(row, log, *, mode="fixture"):
    """Judge only the independently frozen subject. Never trust a claimed count."""
    checker = row["checker"]
    if checker == "unittest":
        return python_controls(row, log)
    # Small fixtures exercise the transport before each G0 producer exists.
    # There is deliberately no product admission path for these three formats.
    require(mode == "fixture", "fixture evidence checker cannot qualify product gate")
    formats = {
        "registry": ("Static", "registry", "row={} checked"),
        "boot": ("Native", "qemu", "FOS_BOOT:{} ok"),
        "proof": ("Formal", "proof", "obligation={} discharged"),
    }
    require(checker in formats, "unavailable evidence checker")
    embedding, kind, template = formats[checker]
    require((row["embedding"], row["kind"]) == (embedding, kind), "wrong evidence type")
    cases = row["cases"]
    require(row["fixture"] and cases and len(cases) == len(set(cases)), "empty or duplicate cases")
    if not log.strip():
        return MISSING
    if any(line.endswith(" fail") for line in log.splitlines()):
        return FAIL
    require(log.splitlines() == [template.format(case) for case in cases],
            "wrong evidence subject or incomplete execution")
    return PASS


def mir_verdict(log, rc, expected):
    """Require a successful isolated Cargo harness and each individual observation."""
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return FAIL
    try:
        complete = mir.complete(log, expected, decode, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError):
        return FAIL
    verdicts = tests(log, rc, {mir.LANE: dict(cases=[mir.TEST])},
                     {"tests/gov09_e2e.rs gov09_e2e": mir.LANE})
    result = verdicts["cargo-test"]
    return result if complete or result == FAIL else MISSING


def mir_suite_verdicts(log, rc, expected):
    """Judge every fos-mir-gate test target, G0 MIR observations, and G1 E2E rows."""
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    verdicts = tests(
        log,
        rc,
        expected["mir_fixtures"],
        expected["mir_harnesses"],
        ignored_harnesses=expected["mir_ignored"],
        aggregate="fos-mir-gate-test",
    )
    try:
        g0_complete = mir.complete(log, expected, decode, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError):
        verdicts[mir.LANE] = FAIL
    else:
        if verdicts[mir.LANE] == PASS and not g0_complete:
            verdicts[mir.LANE] = MISSING

    try:
        g1_complete = mir.complete_g1(log, expected, decode, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError):
        verdicts["gov09_g1_e2e"] = FAIL
    else:
        if verdicts["gov09_g1_e2e"] == PASS and not g1_complete:
            verdicts["gov09_g1_e2e"] = MISSING

    if rc != 0 and not interrupted and FAIL not in verdicts.values():
        verdicts["fos-mir-gate-test"] = FAIL
    elif FAIL in verdicts.values():
        verdicts["fos-mir-gate-test"] = FAIL
    elif any(verdicts[name] != PASS for name in expected["mir_fixtures"]):
        verdicts["fos-mir-gate-test"] = MISSING
    return verdicts


def gov09_g2_verdict(log, rc, expected):
    """Three-state verdict for the separate GOV.09 G2 GenMC lane."""
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    return mir.judge_g2(log, rc, expected, decode, interrupted)


LAB10_FAULTS = {
    "fos-9me-m1-clean": None,
    "fos-9me-m1-premature-close-mutant": "FOS-INV-04/FOS-INV-06:InvQuiescenceAtClose",
    "fos-9me-m1-duplicate-settle-mutant": "FOS-INV-06:InvObligationLinearity",
    "fos-9me-m1-close-with-guest-mutant": "FOS-INV-04/FOS-INV-06:InvQuiescenceAtClose",
    "fos-eo8-m2-clean": None,
    "fos-eo8-m2-amplify-on-transfer-mutant": "FOS-INV-02:InvRightsNeverGrow",
    "fos-eo8-m2-accept-stale-gen-mutant": "FOS-INV-03:InvNoStaleOrRevokedAccess",
    "fos-eo8-m2-accept-revoked-object-mutant": "FOS-INV-03:InvNoStaleOrRevokedAccess",
    "fos-lkr-wm-release-acquire-clean": None,
    "fos-lkr-wm-release-relaxed-stale-witness": "stale",
    "fos-wa8-manifest-valid": None,
    **{case: "manifest" for case in lab10.MANIFEST_FAILURES},
    "fos-czq-refine-valid-history": None,
    "fos-czq-refine-empty-rejected": "EmptyOrIncompleteHistory",
    "fos-czq-refine-drop-required-rejected": "EmptyOrIncompleteHistory",
    "fos-czq-refine-premature-close-rejected": "PrematureClose",
    "fos-czq-refine-duplicate-commit-rejected": "DuplicateCommit",
    "fos-czq-refine-stale-accept-rejected": "ReorderedGeneration",
}


def lab10_observation(line, manifest):
    """Compare the public case data before retaining it and again at replay."""
    require(line.startswith("row=lab10 "), "unexpected LAB.10 output")
    row = decode(line.partition(" ")[2])
    step = row["step"]
    require(type(step) is int and 1 <= step <= len(lab10.FROZEN_CASES), "invalid LAB.10 step")
    case, args, code = lab10.FROZEN_CASES[step - 1]
    fault = LAB10_FAULTS[case]
    require(code == int(fault is not None), "wrong LAB.10 expectation")
    if row.get("unavailable") is True:
        require(row.get("leaked_canary") is False and row.get("run") == manifest["run"]
                and row.get("tree") == manifest["tree"] and row.get("case") == case
                and row.get("observed", {}).get("status") == "did-not-run", "wrong unavailable result")
        return step, MISSING
    wanted = dict(exit=code)
    observed = dict(exit=code, status="failed" if code else "passed")
    if args[0] in ("m1-check", "m2-check"):
        model = args[0][:2].upper()
        fixture = sha(models.MODEL_FILES[model])
        check = models.check_m1 if model == "M1" else models.check_m2
        replay = check(args[-1])
        require(replay["violated_invariant"] == fault and replay["states_explored"] > 1
                and replay["transitions_checked"] > 0, "vacuous or wrong model outcome")
        observed.update(states=replay["states_explored"], transitions=replay["transitions_checked"], fault=fault)
    elif args[0] == "weak-memory-check":
        evidence = lab10.publication_expectation("relaxed" if code else "acquire")
        fixture = evidence["model_sha256"]
        wanted["publication"] = observed["publication"] = evidence
    elif args[0] == "manifest-check":
        fixture = sha(models.PROOF_MANIFEST_PATH)
        wanted["mismatches"] = observed["mismatches"] = lab10.MANIFEST_FAILURES.get(case, [])
    else:
        fixture = hashlib.sha256(f"{case}:{' '.join(args)}".encode()).hexdigest()[:16]
        observed["fault"] = fault
    elapsed = row["elapsed_ms"]
    require(type(elapsed) is int and elapsed >= 0, "invalid LAB.10 duration")
    expected = dict(run=manifest["run"], tree=manifest["tree"], step=step, case=case,
                    fixture=fixture, attempt="attempt-1", first_divergence=None,
                    expected=wanted, observed=observed, unavailable=False, elapsed_ms=elapsed,
                    leaked_canary=False, replay_cmd=f"python3 -IB scripts/check_lab10.py {' '.join(args)}")
    require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True), "wrong LAB.10 evidence")
    return step, PASS


def lab10_verdict(log, rc, manifest):
    steps = []
    unrun = rc is None or rc in (2, 120, 124) or rc < 0
    if rc != 0 and not unrun:
        return FAIL
    for line in log.splitlines():
        try:
            step, result = lab10_observation(line, manifest)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return FAIL
        if steps and step <= steps[-1]:
            return FAIL
        steps.append(step)
        unrun |= result == MISSING
    return PASS if not unrun and len(steps) == len(LAB10_FAULTS) else MISSING


def gov01_verdict(log, run, harness):
    """A library attribute, another compile failure or a zero-test run cannot qualify."""
    target = "crates/lab/fos-seam/tests/gov01_lint.rs"
    controls = [
        ("safe", b"pub fn gov01_probe() {}\n", dict(exit=0, artifacts=[target], errors=[])),
        ("unsafe", b"pub unsafe fn gov01_probe() {}\n",
         dict(exit=101, artifacts=[], errors=[dict(lint="unsafe_code", line=1, forbid=True)])),
    ]
    lines = [line for line in log.splitlines() if line.startswith("row=gov01")]
    for step, line in enumerate(lines, 1):
        if step > len(controls) or not line.startswith("row=gov01 "):
            return FAIL
        case, source, observation = controls[step - 1]
        expected = dict(run=run, step=step, case=case, target=target, embedding="Static",
                        fixture=hashlib.sha256(source).hexdigest(), observed=observation)
        try:
            actual = decode(line.partition(" ")[2])
            if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
                return FAIL
        except (ValueError, RecursionError):
            return FAIL
    return PASS if len(lines) == len(controls) and harness == PASS else MISSING


def gov02_verdict(log, rc, expected):
    """Require a successful GOV.02 Cargo harness and each individual observation."""
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return FAIL
    try:
        complete = gov02.complete(log, expected, decode, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError):
        return FAIL
    verdicts = tests(log, rc, {gov02.LANE: dict(cases=[gov02.TEST])},
                     {"tests/gov02_e2e.rs gov02_e2e": gov02.LANE})
    result = verdicts["cargo-test"]
    return result if complete or result == FAIL else MISSING


def agt01_verdict(log, rc, expected):
    """Require a successful AGT.01 Nerve harness and complete IPC/MCP/CLI surface evidence."""
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return FAIL
    try:
        complete = agt01.complete(log, expected, decode, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError):
        return FAIL
    verdicts = tests(log, rc, {agt01.LANE: dict(cases=[agt01.TEST])},
                     {"tests/agt01_e2e.rs agt01_e2e": agt01.LANE})
    result = verdicts["cargo-test"]
    return result if complete or result == FAIL else MISSING


def lab02_observation(line, manifest):
    """Recompute each public stimulus and the settlement race from the challenge."""
    require(line.startswith(lab02.FRESH_PREFIX), "missing LAB.02 prefix")
    row = decode(line[len(lab02.FRESH_PREFIX):])
    tree, run = manifest["tree"], manifest["run"]
    slot, attempt = row["slot"], row["attempt"]
    require(type(slot) is int and 0 <= slot < 8 and type(attempt) is int and attempt in (1, 2),
            "invalid LAB.02 position")
    seed = lab02.object_seed(tree, run, slot)
    inputs = lab02.object_inputs(seed)
    trace, accepted = lab02.object_trace(tree, seed, inputs)
    require(type(row["elapsed_ms"]) is int and row["elapsed_ms"] >= 0, "invalid elapsed time")
    binaries = row["subjects"]
    require(set(binaries) == set(LAB02_BINARIES)
            and all(re.fullmatch("[0-9a-f]{64}", d) for d in binaries.values())
            and len(set(binaries.values())) == 2, "wrong LAB.02 binaries")
    expected = dict(tree=tree, target=manifest["lab02_target"], run=run, embedding="Simulated",
                    slot=slot, attempt=attempt, seed=seed, status="passed", subjects=binaries,
                    trace_sha256=hashlib.sha256(trace).hexdigest(), elapsed_ms=row["elapsed_ms"],
                    accepted=accepted, refused=64-accepted, replay_exit=0,
                    foreign_seed=lab02.object_seed(tree, run, (slot+1) % 8),
                    altered_error='Error: "object replay diverged at line 2"\n',
                    foreign_error='Error: "object replay diverged at line 1"\n')
    require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "wrong LAB.02 evidence")
    return (attempt, slot), lab02.order_of(inputs), row["trace_sha256"], binaries


def lab02_diagnostic(line, manifest):
    """Keep only bounded public fixture coordinates, never unexpected child output."""
    try:
        require(line.startswith(lab02.FRESH_PREFIX), "missing LAB.02 prefix")
        row = decode(line[len(lab02.FRESH_PREFIX):])
        limits = {"attempt": (1, 2), "slot": (0, 7), "first_divergence": (1, 67)}
        coords = {key: row[key] for key, (low, high) in limits.items()
                  if type(row.get(key)) is int and low <= row[key] <= high}
        reason = row.get("reason")
        if reason in ("missing executable", "repeated order", "process unavailable"):
            coords["reason"] = reason
        if (row.get("status") == "failed" and row.get("embedding") == "Simulated"
                and reason in ("capture", "transition", "clean replay", "altered", "foreign")
                and "attempt" in coords and "slot" in coords
                and (row.get("tree"), row.get("run"), row.get("target"))
                == (manifest["tree"], manifest["run"], manifest["lab02_target"])):
            seed = lab02.object_seed(manifest["tree"], manifest["run"], coords["slot"])
            require(type(row.get("seed")) is int and row["seed"] == seed, "foreign LAB.02 seed")
            coords.update(seed=seed, reason=reason)
            if reason == "transition":
                trace, _ = lab02.object_trace(manifest["tree"], seed, lab02.object_inputs(seed))
                coords["expected"] = hashlib.sha256(trace).hexdigest()
                if re.fullmatch("[0-9a-f]{64}", row.get("observed", "")):
                    coords["observed"] = row["observed"]
            else:
                coords["expected_exit"] = int(reason in ("altered", "foreign"))
                if type(row.get("exit")) is int and -255 <= row["exit"] <= 255:
                    coords["exit"] = row["exit"]
                if reason in ("altered", "foreign"):
                    coords["expected_line"] = 2 if reason == "altered" else 1
            return "row=lab02 failed " + json.dumps(coords)
        return "row=lab02 invalid " + json.dumps(coords)
    except (KeyError, TypeError, ValueError, AttributeError):
        return "row=lab02 invalid observation"


def lab02_verdict(log, rc, manifest, binaries):
    # A completed failure can precede an outer runner interruption.
    if any(line.startswith("row=lab02 failed ") for line in log.splitlines()):
        return FAIL
    if rc is None or rc in (2, 102, 103, 120, 124) or rc < 0:
        return MISSING
    if rc != 0:
        return FAIL
    seen, orders, traces = set(), set(), {}
    try:
        for line in log.splitlines():
            key, order, trace, subjects_seen = lab02_observation(line, manifest)
            _, slot = key
            if key in seen or (binaries is not None and binaries != subjects_seen):
                return FAIL
            if traces.setdefault(slot, trace) != trace:
                return FAIL
            seen.add(key)
            orders.add(order)
    except (KeyError, TypeError, ValueError, AttributeError):
        return FAIL
    if len(seen) != 16 or len(orders) != 8 or binaries is None:
        return MISSING
    return PASS


def frame_row(line, manifest, arch, step, *, interrupted=False):
    if not line.startswith("row=frame "):
        raise ValueError("row prefix")
    try:
        row = decode(line.removeprefix("row=frame "))
    except (ValueError, RecursionError):
        raise ValueError("row encoding") from None
    frame.observation(row, manifest, arch, step, interrupted=interrupted)
    return row


def frame_verdict(log, rc, manifest, arch, efi):
    interrupted = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
    if not interrupted and rc != 0:
        return FAIL
    images = set()
    lines = log.splitlines()
    if interrupted:
        if any(line.startswith("row=invalid-frame ") for line in lines):
            return FAIL
        lines = [line for line in lines if line.startswith("row=frame ")]
    for step, line in enumerate(lines, 1):
        try:
            row = frame_row(line, manifest, arch, step, interrupted=interrupted)
        except ValueError:
            return FAIL
        if (efi and row["efi_sha256"] != efi) or row["image_sha256"] in images:
            return FAIL
        images.add(row["image_sha256"])
    if interrupted:
        return MISSING
    return PASS if efi and images and len(images) == len(frame.CASES[arch]) else MISSING


INVARIANT_JOIN_SPEC = {
    "FOS-INV-01": dict(
        owner="GOV.02",
        embedding="Static",
        required_lanes=(gov02.LANE,),
        required_seed_controls=(
            "gov02_e2e_harness_passes_all_cases",
            "gov02:seeded-registry-and-unsafe-ledger",
        ),
        models=(),
    ),
    "FOS-INV-02": dict(
        owner="NUC.01",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-lt0-revived-rights-and-obsolete-gen-4096",
            "fos-lt0-revived-rights-and-obsolete-gen-16384",
            "nuc-diff:Authority",
            "nuc-diff:WrongGranule",
        ),
        models=("M2",),
    ),
    "FOS-INV-03": dict(
        owner="NUC.01",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-lt0-revived-rights-and-obsolete-gen-4096",
            "fos-lt0-revived-rights-and-obsolete-gen-16384",
            "nuc-diff:Rights",
        ),
        models=("M2",),
    ),
    "FOS-INV-04": dict(
        owner="NUC.02",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-ofj-quiescence-and-obligation-linearity-4096",
            "fos-ofj-quiescence-and-obligation-linearity-16384",
            "nuc-diff:Quiescence",
        ),
        models=("M1",),
    ),
    "FOS-INV-05": dict(
        owner="NUC.02",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-vfw-omitted-retained-mapping-4096",
            "fos-vfw-omitted-retained-mapping-16384",
            "nuc-diff:Ownership",
        ),
        models=(),
    ),
    "FOS-INV-06": dict(
        owner="NUC.02",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-ofj-quiescence-and-obligation-linearity-4096",
            "fos-ofj-quiescence-and-obligation-linearity-16384",
            "nuc-diff:ObligationLeaked",
        ),
        models=("M1",),
    ),
    "FOS-INV-07": dict(
        owner="NUC.02",
        embedding="Simulated",
        required_lanes=(lab04.OBLIGATION, nuc_diff.OBLIGATION),
        required_seed_controls=(
            "fos-1iq-double-refund-4096",
            "fos-1iq-double-refund-16384",
            "nuc-diff:Budget",
            "nuc-diff:neg-drop-last-op-matching-digest",
        ),
        models=("M1",),
    ),
    "FOS-INV-09": dict(
        owner="LAB.02",
        embedding="Simulated",
        required_lanes=(LAB02_LANE,),
        required_seed_controls=(
            "budget_deadlines_and_cleanup_replay_across_processes",
            "replay_rejects_reassigned_or_prematurely_refunded_scheduler_tickets",
            "lab02:fresh-seeds",
        ),
        models=(),
    ),
}


def _sha_if_file(path):
    return sha(path) if path.is_file() else "MISSING"


def _receipt_executed(rcpt):
    """True iff this target produced execution output (not a skipped --static-only placeholder)."""
    if not isinstance(rcpt, dict):
        return False
    return bool(rcpt.get("log", "").strip()) or (rcpt.get("exit") is not None)


def _extract_receipt_index(expected, report):
    """Map receipt target -> receipt dict while flagging malformed, duplicate, or stale receipts."""
    if not isinstance(report, dict) or not isinstance(report.get("receipts"), list):
        return {}, None
    by_target = {}
    commands = expected.get("commands", {})
    for rcpt in report["receipts"]:
        if not isinstance(rcpt, dict) or set(rcpt) - {"offload"} != {"target", "binding", "log", "exit"}:
            return {}, "malformed_receipt"
        target = rcpt["target"]
        if target in by_target:
            return {}, f"repeated_receipt:{target}"
        if commands and target not in commands:
            return {}, f"foreign_receipt:{target}"
        rc, log = rcpt["exit"], rcpt["log"]
        if not ((rc is None or type(rc) is int) and isinstance(log, str)):
            return {}, f"malformed_receipt_output:{target}"
        ended = rcpt.get("offload")
        if rcpt["binding"] != binding(expected, target, rc, log, ended):
            return {}, f"stale_receipt_binding:{target}"
        if "offload" in rcpt:
            # The same rules as in judge(): only a lane of rch has such an end, and it fits the exit and the log.
            try:
                require((commands.get(target) or [])[:2] == ["rch", "exec"], "offload end of a local lane")
                check_end(ended, rc, log)
            except ValueError:
                return {}, f"malformed_receipt_offload:{target}"
        by_target[target] = rcpt
    return by_target, None


def _parse_harness_test_outcomes(log, harnesses, target_fixture):
    """Parse raw Rust terminal lines scoped strictly to `target_fixture` using the same
    ordinal banner/block pairing as `tests()` (handling RCH stdout/stderr multiplexing)."""
    if not isinstance(log, str):
        return {}
    banners = []
    blocks = []
    current = None
    for raw in log.splitlines():
        line = raw.strip()
        if line.startswith("Doc-tests "):
            banners.append(line)
        elif line.startswith("Running "):
            m = re.fullmatch(r"Running (.+) \(.*/([\w-]+)-[0-9a-f]+\)", line)
            banners.append(" ".join(m.groups()) if m else "?")
        elif re.fullmatch(r"running (\d+) tests?", line):
            current = []
        elif case := re.fullmatch(r"test (.+) \.\.\. (ok|FAILED|ignored.*)", line):
            if current is not None:
                state = "ignored" if case[2].startswith("ignored") else case[2]
                current.append((case[1], state))
        elif line.startswith("test result: "):
            if current is not None:
                blocks.append(current)
                current = None
    outcomes = {}
    for banner, cases in zip(banners, blocks):
        if harnesses.get(banner) != target_fixture:
            continue
        for name, state in cases:
            outcomes.setdefault(name, []).append(state)
    # Also surface ignored/FAILED from a truncated in-progress block, never crediting `ok`.
    if current is not None and len(blocks) < len(banners):
        if harnesses.get(banners[len(blocks)]) == target_fixture:
            for name, state in current:
                if state in ("ignored", "FAILED"):
                    outcomes.setdefault(name, []).append(state)
    return outcomes


def _parse_g0_static_rows(receipt):
    """Extract per-invariant static rows and digest from an Appendix C receipt log."""
    rows = {}
    invariants_sha = None
    if not receipt:
        return rows, invariants_sha
    for line in receipt["log"].splitlines():
        if line.startswith(g0_inv.ROW_PREFIX):
            try:
                obj = decode(line[len(g0_inv.ROW_PREFIX):])
            except ValueError:
                continue
            case_id = obj.get("case")
            if isinstance(case_id, str) and case_id.startswith("inv-"):
                rows[case_id.removeprefix("inv-")] = obj
        elif line.startswith(g0_inv.SUMMARY_PREFIX):
            try:
                obj = decode(line[len(g0_inv.SUMMARY_PREFIX):])
            except ValueError:
                continue
            digest = obj.get("invariants_sha256")
            if isinstance(digest, str):
                invariants_sha = digest
    return rows, invariants_sha


def _parse_prefixed_rows(receipt, prefix):
    rows = []
    if not receipt:
        return rows
    for line in receipt["log"].splitlines():
        if line.startswith(prefix):
            try:
                obj = decode(line[len(prefix):])
            except ValueError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def _reconcile_lab10_m1_m2(expected, results, receipt_by_target):
    """Reconcile due G0 models (M1, M2) and publication receipts with LAB.10 separately.

    Bounded readiness fixtures and pending manifest rows NEVER satisfy external formal
    proof requirements (`bounded_cannot_replace_external=True`).
    """
    lanes = expected.get("subjects", {})
    lab10_lane = lanes.get(LAB10_LANE)
    manifest_path = ROOT / "registries/proof_manifest.toml"
    manifest_sha = _sha_if_file(manifest_path)
    first_diff = None
    models_out = {}

    if not manifest_path.is_file():
        return dict(
            bounded_lane=LAB10_LANE,
            bounded_verdict=FAIL,
            external_proof_verdict=FAIL,
            bounded_cannot_replace_external=True,
            publication_reconciled=False,
            proof_manifest_sha256=manifest_sha,
            models={},
            first_difference="missing_proof_manifest",
        )
    try:
        doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return dict(
            bounded_lane=LAB10_LANE,
            bounded_verdict=FAIL,
            external_proof_verdict=FAIL,
            bounded_cannot_replace_external=True,
            publication_reconciled=False,
            proof_manifest_sha256=manifest_sha,
            models={},
            first_difference="malformed_proof_manifest",
        )
    entries = {
        m.get("id"): m for m in doc.get("models", [])
        if isinstance(m, dict) and isinstance(m.get("id"), str)
    }
    manifest_valid = True
    external_statuses = []
    for mid, spec in g0_inv.G0_MODELS.items():
        row = entries.get(mid)
        if not row:
            manifest_valid = False
            first_diff = first_diff or f"proof_manifest_missing_model:{mid}"
            models_out[mid] = dict(status="missing", external_proof_verdict=FAIL)
            continue
        rstatus = row.get("receipt_status")
        if (
            row.get("owner") != spec["owner"]
            or row.get("task") != spec["task"]
            or row.get("due_gate") != spec["due_gate"]
            or row.get("tool") != spec["tool"]
            or row.get("invariants") != list(spec["invariants"])
            or rstatus not in ("pending", "passed", "failed")
        ):
            manifest_valid = False
            first_diff = first_diff or f"proof_manifest_mismatch:{mid}"
            models_out[mid] = dict(
                owner=row.get("owner"),
                due_gate=row.get("due_gate"),
                invariants=row.get("invariants"),
                manifest_receipt_status=rstatus,
                external_proof_verdict=FAIL,
                bounded_cannot_replace_external=True,
            )
            continue
        ext_v = FAIL if rstatus == "failed" else (MISSING if rstatus == "pending" else PASS)
        external_statuses.append(ext_v)
        models_out[mid] = dict(
            owner=spec["owner"],
            due_gate=spec["due_gate"],
            invariants=list(spec["invariants"]),
            manifest_receipt_status=rstatus,
            external_proof_verdict=ext_v,
            bounded_cannot_replace_external=True,
        )

    expected_lab10 = FROZEN_OBLIGATIONS[LAB10_LANE]
    lane_meta_ok = (
        isinstance(lab10_lane, dict)
        and lab10_lane.get("embedding") == expected_lab10["embedding"]
        and lab10_lane.get("target") == expected_lab10["target"]
        and lab10_lane.get("kind") == expected_lab10["kind"]
    )
    if not lane_meta_ok:
        first_diff = first_diff or f"invalid_lane_binding:{LAB10_LANE}"

    lab10_res = results.get(LAB10_LANE, MISSING)
    lab10_rcpt = receipt_by_target.get(LAB10_LANE)
    pub_cases = ("fos-lkr-wm-release-acquire-clean", "fos-lkr-wm-release-relaxed-stale-witness")
    model_cases = {
        "M1": ("fos-9me-m1-clean", "fos-9me-m1-premature-close-mutant", "fos-9me-m1-duplicate-settle-mutant"),
        "M2": ("fos-eo8-m2-clean", "fos-eo8-m2-amplify-on-transfer-mutant", "fos-eo8-m2-accept-stale-gen-mutant"),
    }
    pub_reconciled = (lab10_res == PASS)
    if _receipt_executed(lab10_rcpt) and lab10_res == PASS:
        def _lab10_row_ok(row):
            if not isinstance(row, dict):
                return False
            obs, exp = row.get("observed"), row.get("expected")
            return (
                row.get("unavailable") is False
                and row.get("leaked_canary") is False
                and row.get("first_divergence") is None
                and isinstance(obs, dict) and isinstance(exp, dict)
                and obs.get("exit") == exp.get("exit")
                and obs.get("status") == ("failed" if exp.get("exit") else "passed")
            )

        seen_lab10 = {
            r.get("case"): r for r in _parse_prefixed_rows(lab10_rcpt, "row=lab10 ")
            if isinstance(r.get("case"), str)
        }
        missing_pub = [c for c in pub_cases if not _lab10_row_ok(seen_lab10.get(c))]
        if missing_pub:
            pub_reconciled = False
            first_diff = first_diff or f"lab10_publication_missing:{missing_pub[0]}"
        for mid, req_cases in model_cases.items():
            missing_m = [c for c in req_cases if not _lab10_row_ok(seen_lab10.get(c))]
            if missing_m:
                pub_reconciled = False
                first_diff = first_diff or f"lab10_model_case_missing:{mid}:{missing_m[0]}"

    if not manifest_valid or not lane_meta_ok or lab10_res == FAIL or (lab10_res == PASS and not pub_reconciled):
        bounded_v = FAIL
        first_diff = first_diff or f"bounded_lane_failed:{LAB10_LANE}"
    elif lab10_res == MISSING:
        bounded_v = MISSING
        first_diff = first_diff or f"bounded_lane_unrun:{LAB10_LANE}"
    else:
        bounded_v = PASS

    ext_overall = (
        FAIL if (not manifest_valid or FAIL in external_statuses)
        else MISSING if (not external_statuses or MISSING in external_statuses)
        else PASS
    )
    return dict(
        bounded_lane=LAB10_LANE,
        bounded_verdict=bounded_v,
        external_proof_verdict=ext_overall,
        bounded_cannot_replace_external=True,
        publication_reconciled=pub_reconciled,
        proof_manifest_sha256=manifest_sha,
        models=models_out,
        first_difference=first_diff,
    )


def invariant_execution_audit(expected, results, report=None):
    """fos-z4qz1.1: independently join all 8 G0 Appendix C invariants (`FOS-INV-01`..`07`, `09`)
    to executed bound harnesses, raw terminal outcomes, seeded-fault product lanes, and
    separate M1/M2 LAB.10 reconciliation.

    Returns a deterministic dict with per-invariant audit `rows`, `summary`, and `overall_verdict`.
    Static-only and staged evidence NEVER earn promotion credit (`promotion_credit=False`).
    """
    lanes = expected.get("subjects", {})
    tree = str(expected.get("tree", ""))
    run = str(expected.get("run", ""))
    mode = str(expected.get("mode", ""))
    staged_present = STAGED_OBLIGATION_NAME in lanes
    replay_cmd = f"bash scripts/check.sh --verify {run}.json" if run else g0_inv.REPLAY_CMD

    receipt_by_target, receipt_err = _extract_receipt_index(expected, report)
    static_rcpt = receipt_by_target.get(g0_inv.OBLIGATION)
    static_rows, static_inv_sha = _parse_g0_static_rows(static_rcpt)

    # Determine old (static-only) disposition without mutating `results`.
    if report is not None:
        if not _receipt_executed(static_rcpt):
            static_overall = MISSING
        elif g0_inv.OBLIGATION in lanes and lanes[g0_inv.OBLIGATION].get("checker") == g0_inv.CHECKER:
            static_overall = g0_inv.judge(
                static_rcpt["log"], static_rcpt["exit"], expected, lanes[g0_inv.OBLIGATION]
            )
        else:
            static_overall = FAIL
    else:
        static_overall = PASS

    # Index reviewed harnesses and their producer command + banner map.
    listed = {}
    harness_producer = {}
    for fixture, row in expected.get("fixtures", {}).items():
        if fixture in TARGETS:
            harness_producer[fixture] = ("cargo-test", expected.get("harnesses", {}))
            for case in row["cases"]:
                listed.setdefault(case, []).append((fixture, "crates/" + TARGETS[fixture][0]))
    for crate, row in expected.get("isolated", {}).items():
        sources = {
            fixture: banner.removeprefix("unittests ").split(" ", 1)[0]
            for banner, fixture in row["harnesses"].items() if fixture
        }
        for fixture, frozen in row["fixtures"].items():
            harness_producer[fixture] = (f"{crate}-test", row["harnesses"])
            for case in frozen["cases"]:
                listed.setdefault(case, []).append((fixture, f"/{crate}/{sources.get(fixture)}"))

    # Parse raw terminal outcomes per bound harness when receipts actually executed.
    harness_terminal = {}
    if receipt_by_target:
        for fixture, (prod_cmd, hmap) in harness_producer.items():
            rcpt = receipt_by_target.get(prod_cmd)
            if _receipt_executed(rcpt):
                harness_terminal[fixture] = _parse_harness_test_outcomes(rcpt["log"], hmap, fixture)

    # Parse seeded-fault rows from product lanes when receipts are present.
    lab04_rows = {
        r.get("case"): r for r in _parse_prefixed_rows(receipt_by_target.get(lab04.OBLIGATION), lab04.ROW_PREFIX)
        if isinstance(r.get("case"), str)
    }
    nuc_diff_rows = {
        r.get("case"): r for r in _parse_prefixed_rows(receipt_by_target.get(nuc_diff.OBLIGATION), nuc_diff.ROW_PREFIX)
        if isinstance(r.get("case"), str)
    }

    tool_digests = dict(
        landing_gate_py=_sha_if_file(ROOT / "scripts/landing_gate.py"),
        g0_invariants_evidence_py=_sha_if_file(ROOT / "scripts/g0_invariants_evidence.py"),
        cargo_lock=str(expected.get("lock", "")),
    )
    input_digests = dict(
        g0_invariants_fixture=g0_inv.fixture_digest(ROOT),
        invariants_toml=_sha_if_file(ROOT / "registries/invariants.toml"),
        proof_manifest_toml=_sha_if_file(ROOT / "registries/proof_manifest.toml"),
        invariants_sha256=static_inv_sha or "UNRUN",
    )

    m1_m2 = _reconcile_lab10_m1_m2(expected, results, receipt_by_target)

    rows = []
    verdicts_all = []
    first_overall_diff = receipt_err

    for inv_id, meta in g0_inv.G0_INVARIANTS.items():
        spec = INVARIANT_JOIN_SPEC[inv_id]
        static_row = static_rows.get(inv_id)
        declared_checks = len(meta["checks"])
        static_obs_checks = (
            static_row.get("executed_checks") if isinstance(static_row, dict) else (declared_checks if report is None else 0)
        )
        old_disp = (
            static_row.get("verdict") if isinstance(static_row, dict)
            else (PASS if static_overall == PASS else static_overall)
        )
        if old_disp == "withheld":
            old_disp = MISSING

        inv_verdicts = []
        first_diff = receipt_err
        if receipt_err is not None:
            inv_verdicts.append(FAIL)
        if static_overall == FAIL:
            inv_verdicts.append(FAIL)
            first_diff = first_diff or "static_inventory_failed"
        elif static_overall == MISSING:
            inv_verdicts.append(MISSING)
            first_diff = first_diff or "static_inventory_unrun"

        bound_harnesses = []
        terminal_ok_count = 0
        ignored_count = 0
        for source, test in meta["checks"]:
            owners = listed.get(test, [])
            if len(owners) == 0:
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"invalid_binding:unlisted:{test}"
                continue
            if len(owners) > 1:
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"invalid_binding:duplicate:{test}"
                continue
            fixture_name, bound_src = owners[0]
            if not source.endswith(bound_src):
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"invalid_binding:other_file:{test}:{bound_src}"
                continue
            bound_harnesses.append(fixture_name)
            hv = results.get(fixture_name, MISSING)
            raw_states = (
                harness_terminal[fixture_name].get(test, [])
                if (report is not None and fixture_name in harness_terminal)
                else None
            )
            if raw_states is not None and "ignored" in raw_states:
                ignored_count += raw_states.count("ignored")
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"ignored_bound_test:{fixture_name}:{test}"
            elif raw_states is not None and "FAILED" in raw_states:
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"failed_bound_test:{fixture_name}:{test}"
            elif hv == FAIL:
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"bound_harness_failed:{fixture_name}"
            elif hv == MISSING:
                inv_verdicts.append(MISSING)
                first_diff = first_diff or f"bound_harness_unrun:{fixture_name}"
            elif raw_states is not None:
                if raw_states != ["ok"]:
                    inv_verdicts.append(FAIL)
                    first_diff = first_diff or f"missing_or_failed_terminal_test:{fixture_name}:{test}"
                else:
                    terminal_ok_count += 1
                    inv_verdicts.append(PASS)
            elif report is not None:
                # Harness marked PASS without a raw receipt in report: refuse unbacked credit.
                inv_verdicts.append(FAIL)
                first_diff = first_diff or f"missing_raw_harness_receipt:{fixture_name}"
            else:
                terminal_ok_count += 1
                inv_verdicts.append(PASS)

        # Verify required product / seeded-fault lanes and their (embedding, target) bindings.
        lane_verdicts = {}
        for lane_name in spec["required_lanes"]:
            lane_row = lanes.get(lane_name)
            want_ob = FROZEN_OBLIGATIONS.get(lane_name)
            if not isinstance(lane_row, dict) or not isinstance(want_ob, dict):
                inv_verdicts.append(FAIL)
                lane_verdicts[lane_name] = FAIL
                first_diff = first_diff or f"missing_required_lane:{lane_name}"
                continue
            if (
                lane_row.get("embedding") != want_ob["embedding"]
                or lane_row.get("target") != want_ob["target"]
            ):
                inv_verdicts.append(FAIL)
                lane_verdicts[lane_name] = FAIL
                first_diff = first_diff or f"wrong_target_or_embedding:{lane_name}"
                continue
            lv = results.get(lane_name, MISSING)
            lane_verdicts[lane_name] = lv
            inv_verdicts.append(lv)
            if lv == FAIL:
                first_diff = first_diff or f"product_lane_failed:{lane_name}"
            elif lv == MISSING:
                first_diff = first_diff or f"product_lane_unrun:{lane_name}"

        # Reconcile M1/M2 due models separately without conflating bounded with external proofs.
        for mid in spec["models"]:
            bv = m1_m2["bounded_verdict"]
            inv_verdicts.append(bv)
            if bv == FAIL:
                first_diff = first_diff or f"m1_m2_reconciliation_failed:{mid}:{m1_m2['first_difference']}"
            elif bv == MISSING:
                first_diff = first_diff or f"m1_m2_bounded_unrun:{mid}"

        # Compute per-control expected vs observed seed outcomes independently of upstream
        # summaries when raw product receipts actually executed.
        observed_seeds = {}
        # fos-gmu0o.11: a lane that rch refused has a log too. If its own verdict is did-not-run, so are its
        # controls. That verdict is already among this invariant's, so this never makes a pass.
        has_lab04_rcpt, has_nuc_rcpt = (
            lane_verdicts.get(lane) != MISSING and _receipt_executed(receipt_by_target.get(lane))
            for lane in (lab04.OBLIGATION, nuc_diff.OBLIGATION))
        nuc_4k = nuc_diff_rows.get("objects-v1-4k-16384-seeds")
        nuc_16k = nuc_diff_rows.get("objects-v1-16k-16384-seeds")
        nuc_campaigns_ok = (
            isinstance(nuc_4k, dict) and isinstance(nuc_16k, dict)
            and nuc_4k.get("matched") is True and nuc_16k.get("matched") is True
            and nuc_4k.get("diagnostic") == nuc_diff.objects_diagnostic(4096, nuc_diff.SEEDS_4K)
            and nuc_16k.get("diagnostic") == nuc_diff.objects_diagnostic(16384, nuc_diff.SEEDS_16K)
            and nuc_4k.get("observed_ops") == nuc_diff.FULL_OPS_PER_GRANULE
            and nuc_16k.get("observed_ops") == nuc_diff.FULL_OPS_PER_GRANULE
            and isinstance(nuc_4k.get("coverage_sha256"), str)
            and isinstance(nuc_16k.get("coverage_sha256"), str)
            and nuc_4k.get("coverage_sha256") != nuc_16k.get("coverage_sha256")
        )
        for ctrl in spec["required_seed_controls"]:
            if ctrl.startswith("fos-"):
                if ctrl in lab04_rows:
                    r = lab04_rows[ctrl]
                    ok = (r.get("matched") is True and r.get("is_sensitivity") is True)
                    observed_seeds[ctrl] = PASS if ok else FAIL
                    if not ok:
                        inv_verdicts.append(FAIL)
                        first_diff = first_diff or f"seed_control_failed:{ctrl}"
                elif has_lab04_rcpt:
                    observed_seeds[ctrl] = FAIL
                    inv_verdicts.append(FAIL)
                    first_diff = first_diff or f"missing_seed_control:{ctrl}"
                else:
                    observed_seeds[ctrl] = lane_verdicts.get(lab04.OBLIGATION, MISSING)
            elif ctrl.startswith("nuc-diff:"):
                token = ctrl.split(":", 1)[1]
                nuc_lv = lane_verdicts.get(nuc_diff.OBLIGATION, MISSING)
                if has_nuc_rcpt:
                    if not nuc_campaigns_ok:
                        observed_seeds[ctrl] = FAIL
                        inv_verdicts.append(FAIL)
                        first_diff = first_diff or f"nuc_diff_campaign_invalid:{ctrl}"
                    else:
                        if token == "neg-drop-last-op-matching-digest":
                            row_ok = bool(nuc_diff_rows.get(token) and nuc_diff_rows[token].get("matched") is True)
                        elif token == "ObligationLeaked":
                            fg = nuc_diff_rows.get("funded-guests-grace-and-leak-oracle")
                            row_ok = bool(fg and fg.get("matched") is True)
                        else:
                            hw = nuc_diff_rows.get("hand-worked-two-granule-and-7-faults")
                            row_ok = bool(hw and hw.get("matched") is True)
                        if not row_ok:
                            observed_seeds[ctrl] = FAIL
                            inv_verdicts.append(FAIL)
                            first_diff = first_diff or f"seed_control_failed:{ctrl}"
                        else:
                            observed_seeds[ctrl] = nuc_lv
                            if nuc_lv == FAIL:
                                inv_verdicts.append(FAIL)
                                first_diff = first_diff or f"seed_control_failed:{ctrl}"
                else:
                    observed_seeds[ctrl] = nuc_lv
            elif ctrl == "gov02:seeded-registry-and-unsafe-ledger":
                observed_seeds[ctrl] = lane_verdicts.get(gov02.LANE, MISSING)
            elif ctrl == "lab02:fresh-seeds":
                observed_seeds[ctrl] = lane_verdicts.get(LAB02_LANE, MISSING)
            else:
                # Bound Rust test control (e.g. gov02_e2e or replay test name).
                owners = listed.get(ctrl, [])
                if len(owners) == 1:
                    fn = owners[0][0]
                    if report is not None and fn in harness_terminal:
                        st = harness_terminal[fn].get(ctrl, [])
                        observed_seeds[ctrl] = PASS if st == ["ok"] else (FAIL if st else results.get(fn, MISSING))
                    else:
                        observed_seeds[ctrl] = results.get(fn, MISSING)
                else:
                    observed_seeds[ctrl] = FAIL

        new_disp = FAIL if FAIL in inv_verdicts else MISSING if MISSING in inv_verdicts else PASS
        verdicts_all.append(new_disp)
        if first_overall_diff is None and first_diff is not None:
            first_overall_diff = f"{inv_id}:{first_diff}"

        rows.append(dict(
            invariant=inv_id,
            subject=dict(
                owner=spec["owner"],
                checker=meta["checker"],
                bound_harnesses=sorted(set(bound_harnesses)),
                required_lanes=list(spec["required_lanes"]),
                models=list(spec["models"]),
            ),
            embedding=spec["embedding"],
            target=[FROZEN_OBLIGATIONS[ln]["target"] for ln in spec["required_lanes"] if ln in FROZEN_OBLIGATIONS],
            source_coverage=dict(
                declared_checks=declared_checks,
                static_observed_checks=static_obs_checks,
                static_verdict=old_disp,
            ),
            terminal_count=terminal_ok_count,
            expected_terminal_count=declared_checks,
            ignored_count=ignored_count,
            expected_seed_outcomes=list(spec["required_seed_controls"]),
            observed_seed_outcomes=observed_seeds,
            first_difference=first_diff,
            tree=tree,
            run=run,
            mode=mode,
            tool_digests=tool_digests,
            input_digests=input_digests,
            replay_cmd=replay_cmd,
            old_disposition=old_disp,
            new_disposition=new_disp,
            promotion_credit=False,
        ))

    if m1_m2["bounded_verdict"] == FAIL:
        verdicts_all.append(FAIL)
        first_overall_diff = first_overall_diff or f"LAB.10:{m1_m2['first_difference']}"
    elif m1_m2["bounded_verdict"] == MISSING:
        verdicts_all.append(MISSING)
        first_overall_diff = first_overall_diff or f"LAB.10:{m1_m2['first_difference']}"

    overall = FAIL if FAIL in verdicts_all else MISSING if MISSING in verdicts_all else PASS
    can_promote = (mode == "committed" and not staged_present and overall == PASS)
    counts = Counter()
    for r in rows:
        disposition = r["new_disposition"]
        counts[disposition] += 1
        r["promotion_credit"] = bool(can_promote and disposition == PASS)

    summary = dict(
        obligation=g0_inv.OBLIGATION,
        tree=tree,
        run=run,
        mode=mode,
        old_disposition=static_overall,
        new_disposition=overall,
        overall_verdict=overall,
        promotion_credit=can_promote,
        totals=dict(
            expected=len(rows),
            passed=counts[PASS],
            failed=counts[FAIL],
            did_not_run=counts[MISSING],
        ),
        m1_m2_reconciliation=m1_m2,
        first_difference=first_overall_diff,
        tool_digests=tool_digests,
        input_digests=input_digests,
        replay_cmd=replay_cmd,
    )
    return dict(rows=rows, summary=summary, overall_verdict=overall)


def invariant_executions(expected, results, report=None):
    """fos-z4qz1.1: the Appendix C rows show each bound check exists in the tree. The obligation
    passes only if this run also executed and passed every bound frozen harness, its raw
    terminal checks, its required seeded-fault product lanes, and separate M1/M2 LAB.10
    reconciliation."""
    return invariant_execution_audit(expected, results, report=report)["overall_verdict"]


def lab11_executions(expected, results):
    """fos-yoqv9 / fos-ldap6: NUC.01/02 differential + LAB.11 G0 requires that on this same
    selector, source closure and run, the actual fos-reference `divergences` Rust test inventory
    (matching registries/divergences.toml 1-to-1) AND every joined LAB.11 G0 producer harness
    (readiness/LAB.04, LAB.04 kernel oracles, NUC.01, NUC.02, lab11-integration,
    divergences-registry) also executed and passed."""
    reg_path = ROOT / "registries/divergences.toml"
    if not reg_path.is_file():
        return FAIL
    try:
        reg_doc = tomllib.loads(reg_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return FAIL
    rows = reg_doc.get("divergence")
    if not isinstance(rows, list) or len(rows) != 8:
        return FAIL
    want_div_tests = []
    for row in rows:
        spec = row.get("test") if isinstance(row, dict) else None
        if not isinstance(spec, str) or not spec.startswith("divergences::"):
            return FAIL
        want_div_tests.append(spec.split("::", 1)[1])
    if len(want_div_tests) != len(set(want_div_tests)):
        return FAIL
    div_fixture = expected.get("fixtures", {}).get("divergences")
    if not isinstance(div_fixture, dict) or sorted(div_fixture.get("cases", [])) != sorted(want_div_tests):
        return FAIL

    verdicts = [results.get("divergences", MISSING)]
    required_isolated = (
        ("fos-oracle-readiness", ("lab04_lab11", "lab04_lab11_e2e")),
        ("fos-nucleus-object", ("nuc01", "nuc01_e2e")),
        ("fos-nucleus-region", ("nuc02", "nuc02_e2e", "nuc02_units")),
    )
    isolated = expected.get("isolated", {})
    for crate, suites in required_isolated:
        entry = isolated.get(crate)
        if not isinstance(entry, dict) or not isinstance(entry.get("fixtures"), dict):
            return FAIL
        for suite in suites:
            if suite not in entry["fixtures"]:
                return FAIL
            verdicts.append(results.get(suite, MISSING))
    for lane in (lab04.OBLIGATION, "lab11-integration", "divergences-registry"):
        if lane not in expected.get("subjects", {}):
            return FAIL
        verdicts.append(results.get(lane, MISSING))
    return FAIL if FAIL in verdicts else MISSING if MISSING in verdicts else PASS


def rel_row(line, manifest, arch, step):
    if not line.startswith("row=rel01 "):
        raise ValueError("row prefix")
    try:
        row = decode(line.removeprefix("row=rel01 "))
    except (ValueError, RecursionError):
        raise ValueError("row encoding") from None
    frame.rel_observation(row, manifest, arch, step, frame.rel_cases(ROOT))
    return row


def rel_diagnostic(line):
    """Bounded public coordinates of a refused REL.01 row, so a stall names its inputs: how QEMU
    stopped, the first stage the guest reached, and the firmware and store it ran under."""
    try:
        row = decode(line.removeprefix("row=rel01 "))
    except (ValueError, RecursionError):
        return ""
    if not isinstance(row, dict):
        return ""
    found = []
    if row.get("status") == "did-not-run":
        found.append("status=did-not-run")
    if row.get("stop") in ("deadline", "host", "exit"):
        found.append(f"stop={row['stop']}")
    if "first_stage" in row and row["first_stage"] in (None, "loader", "handoff", "mmu", "trap", "timer", "ready"):
        found.append(f"first_stage={row['first_stage'] or 'none'}")
    if type(row.get("returncode")) is int and -255 <= row["returncode"] <= 255:
        found.append(f"returncode={row['returncode']}")
    for key in ("firmware_sha256", "vars_template_sha256"):
        if isinstance(row.get(key), str) and re.fullmatch("[0-9a-f]{64}", row[key]):
            found.append(f"{key}={row[key]}")
    return "".join(" " + item for item in found)


def rel_verdict(log, rc, manifest, arch, efi, builder, frame_result, program=None):
    """Every planned disk in order, from this run's verified EFI, fos-image and Linux program. A disk
    boot does not stand in for the loader's own positive and refusal sets: the FRM lane on that EFI
    must pass too."""
    interrupted = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
    if not interrupted and rc != 0:
        return FAIL
    rows = []
    lines = log.splitlines()
    if interrupted:
        lines = [line for line in lines if line.startswith("row=")]
    for step, line in enumerate(lines, 1):
        # The runner emits a row even for an unrun disk. Only its own slot may be
        # skipped, and only on interruption. Keep checking later disks in place.
        missing = f"row=invalid-rel01 step={step} mismatch=status status=did-not-run"
        if interrupted and (line == missing or line.startswith(missing + " ")):
            if step > len(frame.rel_cases(ROOT)):
                return FAIL
            continue
        try:
            rows.append(rel_row(line, manifest, arch, step))
        except ValueError:
            return FAIL
    if any((efi and row["efi_sha256"] != efi)
           or (builder and row["builder_sha256"] != builder)
           or (program and row["program_sha256"] not in (None, program)) for row in rows):
        return FAIL
    if interrupted or not efi or not builder or (not program and any(row["program_sha256"] for row in rows)):
        return MISSING
    if len(rows) != len(frame.rel_cases(ROOT)):
        return FAIL
    return frame_result if frame_result in (PASS, FAIL) else MISSING


def nic_row(line, manifest, arch):
    if not line.startswith("row=nic "):
        raise ValueError("row prefix")
    try:
        row = decode(line.removeprefix("row=nic "))
    except (ValueError, RecursionError):
        raise ValueError("row encoding") from None
    frame.nic_observation(row, manifest, arch)
    return row


def closing_verdict(log, rc, prefix, parse, inputs):
    """One closing row from this run's verified `inputs`. Without each of them or the row, the lane did not run."""
    interrupted = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
    if not interrupted and rc != 0:
        return FAIL
    rows = []
    lines = log.splitlines()
    if interrupted:
        lines = [line for line in lines if line.startswith(prefix)]
    for line in lines:
        try:
            rows.append(parse(line))
        except ValueError:
            return FAIL
    if len(rows) > 1 or (rows and any(digest and rows[0][key] != digest for key, digest in inputs.items())):
        return FAIL
    if interrupted:
        return MISSING
    return PASS if rows and all(inputs.values()) else MISSING


def nic_verdict(log, rc, manifest, arch, efi):
    return closing_verdict(log, rc, "row=nic ", lambda line: nic_row(line, manifest, arch), {"efi_sha256": efi})


def threads_row(line, manifest, arch):
    if not line.startswith("row=threads "):
        raise ValueError("row prefix")
    try:
        row = decode(line.removeprefix("row=threads "))
    except (ValueError, RecursionError):
        raise ValueError("row encoding") from None
    frame.threads_observation(row, manifest, arch)
    return row


def threads_failed(line, arch):
    """The cases of a refused run that did not pass, by their frozen names only."""
    try:
        row = decode(line.removeprefix("row=threads "))
    except (ValueError, RecursionError):
        return ""
    cases = row.get("cases") if isinstance(row, dict) else None
    wrong = [name for name in frame.THREADS_CASES[arch] if isinstance(cases, dict) and cases.get(name) != "pass"]
    return " failed=" + ",".join(wrong) if wrong else ""


def threads_verdict(log, rc, manifest, arch, efi):
    return closing_verdict(log, rc, "row=threads ", lambda line: threads_row(line, manifest, arch), {"efi_sha256": efi})


def tier0_row(line, manifest, arch):
    if not line.startswith("row=tier0 "):
        raise ValueError("row prefix")
    try:
        row = decode(line.removeprefix("row=tier0 "))
    except (ValueError, RecursionError):
        raise ValueError("row encoding") from None
    frame.tier0_observation(row, manifest, arch, tier0.planned(arch, ROOT))
    return row


def tier0_changed(line, arch):
    """The rows of a refused run that no longer fit the list, by their committed names only."""
    try:
        row = decode(line.removeprefix("row=tier0 "))
    except (ValueError, RecursionError):
        return ""
    changed = row.get("changed") if isinstance(row, dict) else None
    known = [name for name in tier0.reference(ROOT)[arch]["rows"] if isinstance(changed, list) and name in changed]
    return " changed=" + ",".join(known) if known else ""


def tier0_verdict(log, rc, manifest, arch, efi, builder):
    return closing_verdict(log, rc, "row=tier0 ", lambda line: tier0_row(line, manifest, arch),
                           {"efi_sha256": efi, "builder_sha256": builder})


def with_rows(results, log, wanted):
    """The verdicts of a suite that has to print so many rows of each kind.

    A test that must not run prints a row `KIND-unrun test=NAME`, and Cargo counts it as failed. If no other test failed,
    the suite did not run."""
    unrun = re.findall(r"(?m)^row=[\w-]+-unrun test=(\w+) ", log)
    failed = re.findall(r"(?m)^test (.+) \.\.\. FAILED$", log)
    if failed and sorted(failed) == sorted(unrun):
        return {name: MISSING if verdict == FAIL else verdict for name, verdict in results.items()}
    printed = Counter(re.findall(r"(?m)^row=([\w-]+) ", log))
    if any(printed[kind] != count for kind, count in wanted.items()):
        return {name: MISSING if verdict == PASS else verdict for name, verdict in results.items()}
    return results


def web_verdict(log, rc, fixtures):
    """Each frozen test of the website's kernel passed once, in its own file."""
    passed, name = {name: [] for name in fixtures}, None
    for line in log.splitlines():
        if line.endswith(":") and line[:-1] in fixtures:
            name = line[:-1]
        elif line.startswith("(fail) "):
            return FAIL
        elif line.startswith("(pass) ") and name:
            passed[name].append(line.removeprefix("(pass) "))
    if rc is None or rc < 0:
        return MISSING
    if rc:
        return FAIL
    whole = f"Ran {sum(len(row['cases']) for row in fixtures.values())} tests across {len(fixtures)} files."
    return PASS if (whole in log.splitlines() and all(
        sorted(passed[name]) == sorted(row["cases"]) for name, row in fixtures.items())) else MISSING


def judge(expected, report, *, obligations=None, missing=None, verifiers=None):
    require(isinstance(report, dict) and set(report) == {"manifest", "receipts"}
            and isinstance(report["manifest"], dict) and isinstance(report["receipts"], list),
            "malformed gate report")
    require(report["manifest"] == expected, "foreign or incomplete manifest")
    mode = expected.get("mode")
    require(mode in ("committed", "staged", "fixture"), "invalid gate mode")
    lanes = expected["subjects"]
    active_obligations = FROZEN_OBLIGATIONS if obligations is None else obligations
    active_missing = G0 if missing is None else missing
    active_verifiers = product_g0_verifiers() if verifiers is None else verifiers
    if mode != "fixture":
        staged = mode == "staged"
        if obligations is None:
            require(lanes == subjects(staged, missing=active_missing, verifiers=active_verifiers, mode=mode),
                    "invalid subject inventory")
        partition_obligations(
            active_obligations, lanes, expected["commands"], staged=staged,
            missing=active_missing, verifiers=active_verifiers, mode=mode,
            require_commands="obligations" in expected,
        )
        if "obligations" in expected:
            require(expected["obligations"] == freeze_obligations(active_obligations, staged=staged),
                    "invalid frozen obligations manifest")
    elif obligations is not None:
        partition_obligations(
            active_obligations, lanes, expected["commands"],
            staged=STAGED_OBLIGATION_NAME in lanes,
            missing=active_missing, verifiers=active_verifiers, mode="fixture",
            require_commands="obligations" in expected,
        )
    results = dict.fromkeys(lanes, MISSING)
    isolated = expected.get("isolated", {})
    if "isolated" in expected:
        validate_isolated_manifest(
            isolated, require_all=(mode != "fixture"),
            commands=expected["commands"] if mode != "fixture" else None,
        )
    isolated_tests = {f"{crate}-test": crate for crate in isolated}
    verifier_by_producer = {
        v.get("producer", name): (name, v)
        for name, v in active_verifiers.items()
    }
    lab02_result, lab02_binaries = ("", None), None
    frame_logs, nic_logs, threads_logs, rel_logs, tier0_logs, efi = {}, {}, {}, {}, {}, {}
    rel01_builder = None
    programs = {}
    seen = set()
    for receipt in report["receipts"]:
        require(isinstance(receipt, dict)
                and set(receipt) - {"offload"} == {"target", "binding", "log", "exit"}, "malformed receipt")
        target = receipt["target"]
        require(target in expected["commands"] and target not in seen, "duplicate or foreign receipt")
        seen.add(target)
        rc, log = receipt["exit"], receipt["log"]
        require((rc is None or type(rc) is int) and isinstance(log, str), "malformed output")
        ended = receipt.get("offload")
        require(receipt["binding"] == binding(expected, target, rc, log, ended), "stale receipt")
        remote = (expected["commands"][target] or [])[:2] == ["rch", "exec"]
        if "offload" in receipt:
            require(remote, "offload end of a local lane")
            check_end(ended, rc, log)
        if (remote and not settled(rc, ended, log)) or (rc and networked(target) and log.endswith(UNFETCHED)):
            # Did not run; each branch still fails a counterexample the log already holds.
            rc = None
        if target in verifier_by_producer:
            needs_source = bool(verifier_by_producer[target][1].get("require_source_receipt", False))
        else:
            # A local QEMU lane runs exported files and is bound to the verified EFI instead.
            needs_source = (
                target not in ("fmt", mir.G2_LANE, WEB_LANE) and target not in frame.NIC_LANES | frame.THREADS_LANES
                and target not in frame.REL_LANES and target not in frame.TIER0_LANES
                and (target not in lanes or target in (mir.LANE, gov02.LANE, agt01.LANE))
            )
        if (needs_source
                and rc == 0
                and not verify_source(log, expected["commands"][target], expected["files"])):
            rc = None
        if target in frame.LANES:
            frame_logs[target] = (log, rc)
        elif target in frame.NIC_LANES:
            nic_logs[target] = (log, rc)
        elif target in frame.THREADS_LANES:
            threads_logs[target] = (log, rc)
        elif target in frame.REL_LANES:
            rel_logs[target] = (log, rc)
        elif target in frame.TIER0_LANES:
            tier0_logs[target] = (log, rc)
        elif target in frame.BUILDS:
            hashes = [line for line in log.splitlines() if line.startswith("row=")]
            if rc is None or rc in (102, 103, 120, 124) or rc < 0:
                results[target] = MISSING
            elif rc != 0 or len(hashes) > 1:
                results[target] = FAIL
            elif not hashes or "Finished " not in log or "profile" not in log:
                results[target] = MISSING
            elif not re.fullmatch("row=efi [a-f0-9]{64}", hashes[0]) or hashes[0] == "row=efi " + "0" * 64:
                results[target] = FAIL
            else:
                efi[frame.BUILDS[target]] = hashes[0].split()[1]
                results[target] = PASS
        elif target == LAB10_LANE:
            results[target] = lab10_verdict(log, rc, expected)
        elif target == LAB02_LANE:
            lab02_result = (log, rc)
        elif target == LAB02_BUILD:
            hashes = re.findall(r"(?m)^row=lab02-build ([a-f0-9]{64}) ([a-f0-9]{64})$", log)
            if rc is None or rc in (102, 103, 120, 124) or rc < 0:
                results[target] = MISSING
            elif rc != 0 or len(hashes) > 1:
                results[target] = FAIL
            elif not hashes or "Finished " not in log or "profile" not in log:
                results[target] = MISSING
            else:
                lab02_binaries = dict(zip(LAB02_BINARIES, hashes[0], strict=True))
                results[target] = PASS
        elif target == REL01_BUILD or target in frame.PROGRAMS:
            row = "rel01-build" if target == REL01_BUILD else "linux-program"
            hashes = re.findall(rf"(?m)^row={row} ([a-f0-9]{{64}})$", log)
            if rc is None or rc in (102, 103, 120, 124) or rc < 0:
                results[target] = MISSING
            elif rc != 0 or len(hashes) > 1:
                results[target] = FAIL
            elif not hashes or "Finished " not in log or "profile" not in log:
                results[target] = MISSING
            else:
                if target == REL01_BUILD:
                    rel01_builder = hashes[0]
                else:
                    programs[frame.PROGRAMS[target]] = hashes[0]
                results[target] = PASS
        elif target == WEB_BUILD:
            hashes = re.findall(r"(?m)^row=web-build [a-f0-9]{64} [a-f0-9]{64}$", log)
            if rc is None or rc in (102, 103, 120, 124) or rc < 0:
                results[target] = MISSING
            elif rc != 0 or len(hashes) > 1 or re.search("(?m)^row=web-path ", log):
                results[target] = FAIL
            elif not hashes or "Finished " not in log or "profile" not in log:
                results[target] = MISSING
            else:
                results[target] = PASS
        elif target == WEB_LANE:
            results[target] = web_verdict(log, rc, expected["web"])
        elif target == mir.LANE:
            if "mir_fixtures" in expected:
                results.update(mir_suite_verdicts(log, rc, expected))
            else:
                results[target] = mir_verdict(log, rc, expected)
        elif target == mir.G2_LANE:
            results[target] = gov09_g2_verdict(log, rc, expected)
        elif target == gov02.LANE:
            results[target] = gov02_verdict(log, rc, expected)
        elif target == agt01.LANE:
            results[target] = agt01_verdict(log, rc, expected)
        elif target in verifier_by_producer:
            ob_name, verifier = verifier_by_producer[target]
            verdict_value = verifier["judge"](log, rc, expected, lanes[ob_name])
            require(verdict_value in (PASS, FAIL, MISSING), f"invalid verifier verdict for {ob_name}")
            results[ob_name] = verdict_value
            if target != ob_name:
                results[target] = verdict_value
        elif target in isolated_tests:
            crate = isolated[isolated_tests[target]]
            verdicts = tests(log, rc, crate["fixtures"], crate["harnesses"], aggregate=target)
            wanted = ISOLATED[isolated_tests[target]].get("rows")
            results.update(with_rows(verdicts, log, wanted) if wanted else verdicts)
        elif target == "cargo-test":
            # A staged preview with no changed paths still runs --no-overlay.
            # It retains the unrun committed-tree obligation either way.
            results.update(tests(log, rc, expected["fixtures"], expected["harnesses"],
                                 expected.get("base"), "--overlay-path" in expected["commands"][target]))
            if GOV01_LANE in lanes:
                status = gov01_verdict(log, expected["run"], results.get("registry-check"))
                results[GOV01_LANE] = status
                if status == FAIL or results[target] == PASS:
                    results[target] = status
        elif rc is None or rc in (102, 103, 120, 124) or rc < 0:
            lane = lanes.get(target)
            failed = (lane and lane["checker"] == "unittest"
                      and python_controls(lane, log) == FAIL)
            results[target] = FAIL if failed else MISSING
        elif rc != 0:
            results[target] = FAIL
        elif target in lanes:
            results[target] = non_cargo(lanes[target], log, mode=mode)
        elif target == "fmt":
            # It says how many files it looked at. That has to be every Rust file of the export.
            files = sum(path.endswith(".rs") for path in expected["files"])
            looked_at = re.findall(r"(?m)^fmt: (\d+) files, (\d+) of them still unformatted$", log)
            results[target] = MISSING if not files or [seen for seen, _ in looked_at] != [str(files)] else (
                PASS if int(looked_at[0][1]) == STILL_UNFORMATTED else FAIL)
        else:
            results[target] = PASS if (
                re.search(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)
                and "Finished " in log and "profile" in log) else MISSING
    # G2 judged whatever binary it found. Only a verified build of these bytes
    # makes that binary this tree's verifier.
    if results.get(mir.G2_LANE) == PASS and results.get(G2_BUILD) != PASS:
        results[mir.G2_LANE] = MISSING
    # The site's tests say nothing about this tree without a build of it.
    if results.get(WEB_LANE) == PASS and results.get(WEB_BUILD) != PASS:
        results[WEB_LANE] = MISSING
    if LAB02_LANE in expected["commands"]:
        results[LAB02_LANE] = lab02_verdict(*lab02_result, expected, lab02_binaries)
    for name, (log, rc) in frame_logs.items():
        arch = frame.LANES[name]
        results[name] = frame_verdict(log, rc, expected, arch, efi.get(arch))
    for name, (log, rc) in nic_logs.items():
        arch = frame.NIC_LANES[name]
        results[name] = nic_verdict(log, rc, expected, arch, efi.get(arch))
    for name, (log, rc) in threads_logs.items():
        arch = frame.THREADS_LANES[name]
        results[name] = threads_verdict(log, rc, expected, arch, efi.get(arch))
    for name, (log, rc) in rel_logs.items():
        arch = frame.REL_LANES[name]
        suite = {isa: lane for lane, isa in frame.LANES.items()}[arch]
        results[name] = rel_verdict(log, rc, expected, arch, efi.get(arch), rel01_builder,
                                    results.get(suite, MISSING), programs.get(arch))
    for name, (log, rc) in tier0_logs.items():
        arch = frame.TIER0_LANES[name]
        results[name] = tier0_verdict(log, rc, expected, arch, efi.get(arch), rel01_builder)
    if (results.get(nuc_diff.OBLIGATION) == PASS
            and lanes.get(nuc_diff.OBLIGATION, {}).get("checker") == nuc_diff.CHECKER):
        results[nuc_diff.OBLIGATION] = lab11_executions(expected, results)
    if (results.get(g0_inv.OBLIGATION) == PASS
            and lanes.get(g0_inv.OBLIGATION, {}).get("checker") == g0_inv.CHECKER):
        results[g0_inv.OBLIGATION] = invariant_executions(expected, results, report=report)
    extra = ([*expected["mir_fixtures"], "fos-mir-gate-test"]
             if "mir_fixtures" in expected else [])
    for target, crate in isolated_tests.items():
        extra += [*isolated[crate]["fixtures"], target]
    order = [*lanes, *expected["commands"], *expected["fixtures"], *extra]
    for name in order:
        results.setdefault(name, MISSING)
    # One canonical order whichever receipts arrived, so reports compare line by line.
    return {name: results[name] for name in dict.fromkeys([*order, *results])}


def binding(manifest, target, rc, log, ended=None):
    data = json.dumps([manifest, target, rc, log] + ([ended] if ended else []), sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def record(manifest, target, rc, log, ended=None):
    # Keep the worker's exact content receipt and named terminal evidence.
    # Drop environment dumps, assertion payloads and host tool chatter.
    keep = re.compile(
        r"^(?:\[RCH\] (?:source content receipt: |remote )|\s*(?:Finished |Running |Doc-tests )"
        r"|running \d+ tests?|test .+ \.\.\. |test result: |source=Linux isa="
        r"|test_\w+ \(__main__\.|Ran \d+ tests? in |OK\b|FAILED\b|runner timeout"
        r"|working overlay |AssertionError\b|row=|FOS_BOOT:|obligation=|fmt: "
        r"|\{\"status\": \"unavailable\")")
    lines = []
    canary = (hashlib.sha256(manifest["run"].encode()).hexdigest()
              if target in (mir.LANE, mir.G2_LANE, gov02.LANE, agt01.LANE)
              or target in G0_CANARY_SCRUB else None)
    for line in log.splitlines():
        if target in frame.LANES:
            if not line.startswith("row="):
                continue
            if rc is None and line.startswith("row=frame ") and not line.endswith("}"):
                continue  # Timeout in a partial JSON line.
            step = len(lines) + 1
            try:
                row = frame_row(line, manifest, frame.LANES[target], step,
                                interrupted=rc is None or rc in (2, 102, 103, 120, 124) or rc < 0)
                lines.append("row=frame " + json.dumps(row, sort_keys=True))
            except ValueError as exc:
                lines.append(f"row=invalid-frame step={step} mismatch={exc}")
        elif target in frame.NIC_LANES:
            if not line.startswith("row="):
                continue
            try:
                row = nic_row(line, manifest, frame.NIC_LANES[target])
                lines.append("row=nic " + json.dumps(row, sort_keys=True))
            except ValueError as exc:
                lines.append(f"row=invalid-nic mismatch={exc}")
        elif target in frame.THREADS_LANES:
            if not line.startswith("row="):
                continue
            arch = frame.THREADS_LANES[target]
            try:
                lines.append("row=threads " + json.dumps(threads_row(line, manifest, arch), sort_keys=True))
            except ValueError as exc:
                lines.append(f"row=invalid-threads mismatch={exc}{threads_failed(line, arch)}")
        elif target in frame.REL_LANES:
            if not line.startswith("row="):
                continue
            step = len(lines) + 1
            try:
                row = rel_row(line, manifest, frame.REL_LANES[target], step)
                lines.append("row=rel01 " + json.dumps(row, sort_keys=True))
            except ValueError as exc:
                lines.append(f"row=invalid-rel01 step={step} mismatch={exc}{rel_diagnostic(line)}")
        elif target in frame.TIER0_LANES:
            if not line.startswith("row="):
                continue
            arch = frame.TIER0_LANES[target]
            try:
                lines.append("row=tier0 " + json.dumps(tier0_row(line, manifest, arch), sort_keys=True))
            except ValueError as exc:
                lines.append(f"row=invalid-tier0 mismatch={exc}{tier0_changed(line, arch)}")
        elif target == LAB10_LANE:
            if rc is None and (line == "runner timeout" or not line.startswith("row=lab10 ")):
                continue
            try:
                step, status = lab10_observation(line, manifest)
                if status == PASS:
                    lines.append(line)
                else:
                    # No arbitrary diagnostics or paths from a failed child.
                    lines.append("row=lab10 " + json.dumps(dict(
                        step=step, case=lab10.FROZEN_CASES[step - 1][0], run=manifest["run"],
                        tree=manifest["tree"], unavailable=True, leaked_canary=False,
                        observed=dict(status="did-not-run"))))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                if rc is not None or line.endswith("}"):
                    lines.append("row=lab10 {}")
        elif target == LAB02_LANE:
            # Only the public objects-v1 fixture may appear in the report.
            # An unexpected line must invalidate the log even if 16 rows pass.
            try:
                lab02_observation(line, manifest)
                lines.append(line)
            except (KeyError, TypeError, ValueError, AttributeError):
                lines.append(lab02_diagnostic(line, manifest))
        elif target == WEB_LANE:
            # bun also tells how long a test took and what a failed one saw. Neither belongs in a report.
            if found := WEB_RESULT.fullmatch(line):
                lines.append(found[1])
            elif line.endswith(":") and line[:-1] in WEB_TESTS or line == "runner timeout":
                lines.append(line)
        elif canary and canary in line:
            if target in G0_CANARY_SCRUB:
                lines.append(G0_CANARY_SCRUB[target])
            elif target == mir.LANE:
                lines.append("row=gov09 {}")
            elif target == mir.G2_LANE:
                lines.append("row=gov09-g2 {}")
            elif target == agt01.LANE:
                lines.append("row=agt01 {}")
            else:
                lines.append("row=gov02 {}")
        elif line.startswith("AssertionError"):
            lines.append("AssertionError")
        elif target in PYTHON_SUITES:
            if (UNIT_RESULT.fullmatch(line) or line in ("OK", "runner timeout")
                    or re.fullmatch(r"Ran \d+ tests? in [\d.]+s", line)):
                lines.append(line)
        elif "g1_invariants" in manifest and g1_inv.HEADER.fullmatch(line):
            lines.append(line)
        elif keep.match(line) and line != UNFETCHED:
            lines.append(line)
    if rc and fetch_failed(target, log):
        lines.append(UNFETCHED)
    safe = "\n".join(lines)
    receipt = dict(target=target, binding=binding(manifest, target, rc, safe, ended), log=safe, exit=rc)
    return dict(receipt, offload=ended) if ended else receipt


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate JSON key")
    return dict(pairs)


def decode(text):
    try:
        return json.loads(text, object_pairs_hook=unique)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed receipt JSON at character {exc.pos}") from exc


def git(*args):
    return subprocess.check_output(["git", *args], timeout=60).decode().strip("\n")


def fixture_git_env():
    """Keep the invoking checkout's index, object store and work tree out of test repositories."""
    local = set(git("rev-parse", "--local-env-vars").splitlines())
    return {name: value for name, value in os.environ.items() if name not in local}


def matching_overlay(paths):
    for path in paths:
        source, snapshot = Path(path), ROOT / path
        if source.is_symlink() or snapshot.is_symlink() or source.exists() != snapshot.exists():
            return False
        if source.exists() and (source.read_bytes() != snapshot.read_bytes()
                                or source.stat().st_mode & 0o111 != snapshot.stat().st_mode & 0o111):
            return False
    return True


def lab02_products(directory):
    products = [directory / item for item in LAB02_BINARIES]
    if not all(p.is_file() and p.resolve() == p and os.access(p, os.X_OK) for p in products):
        return None
    hashes = [sha(path) for path in products]
    return hashes if len(set(hashes)) == len(products) else None


def efi_product(arch):
    path = ROOT / frame.product(arch)
    return sha(path) if path.is_file() and path.resolve() == path and path.stat().st_size else None


def rel01_bin(target):
    return f"{REL01_DIR}/{target}/debug/fos-image"


def rel01_product(target):
    path = ROOT / rel01_bin(target)
    return sha(path) if path.is_file() and path.resolve() == path and path.stat().st_size else None


def program_product(arch):
    path = ROOT / frame.program(arch)
    return sha(path) if path.is_file() and path.resolve() == path and path.stat().st_size else None


def web_products():
    """The digests of the website's two programs that this run has built, None without them."""
    products = [ROOT / WEB_DIR / "wasm32-wasip1/release" / f"{name}.wasm" for name in WEB_PROGRAMS]
    if not all(p.is_file() and p.resolve() == p and p.stat().st_size for p in products):
        return None
    return [sha(path) for path in products]


def web_rows(hashes):
    """What a build of the website's kernel says: its digests, and each program that names a folder of its builder."""
    return ["row=web-build " + " ".join(hashes)] + [
        f"row=web-path {name}" for name in WEB_PROGRAMS
        if WEB_PATHS.search((ROOT / WEB_DIR / "wasm32-wasip1/release" / f"{name}.wasm").read_bytes())]


def build_environment(name, manifest):
    """The environment of an offloaded lane. A build whose product this run uses gets its own fresh directory."""
    # RCH binds inherited Cargo profile settings to the command in its
    # source receipt. Only the profiles in the exported tree and the
    # manifest's explicit arguments may choose how the gate builds.
    env = {key: value for key, value in os.environ.items()
           if key not in ("CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL", "FOS_FRAME_RUN", "FOS_SOURCE_TREE")
           and not key.startswith("CARGO_PROFILE_")}
    if name == "fos-nucleus-region-test":
        # The integrated Graft scripts run in a source-only export. Bind
        # them to this run, never to an ambient tree or a directory name.
        # verify_source still checks every byte and mode on the worker.
        env["FOS_FRAME_RUN"] = manifest["run"]
        env["FOS_SOURCE_TREE"] = manifest["tree"]
        forwarded = [v.strip() for v in env.get("RCH_ENV_ALLOWLIST", "").split(",") if v.strip()]
        env["RCH_ENV_ALLOWLIST"] = ",".join(dict.fromkeys([*forwarded, "FOS_FRAME_RUN", "FOS_SOURCE_TREE"]))
    if name in frame.BUILDS:
        what, directory = "Frame", ROOT / ("target-frame-" + frame.BUILDS[name])
    elif name in frame.PROGRAMS:
        what, directory = "the Linux program", ROOT / ("target-program-" + frame.PROGRAMS[name])
    elif name == LAB02_BUILD:
        what, directory = "LAB.02", ROOT / LAB02_DIR
    elif name == REL01_BUILD:
        what, directory = "REL.01", ROOT / REL01_DIR
    elif name == WEB_BUILD:
        what, directory = "the website's kernel", ROOT / WEB_DIR
    elif name == G2_BUILD:
        # RCH returns the artifacts here, inside this run's fresh export,
        # from whichever darwin-capable worker is free.
        return {**env, "CARGO_TARGET_DIR": str(ROOT / G2_TARGET_DIR), "RCH_WORKER": G2_WORKERS}
    else:
        return env
    if directory.exists() or directory.is_symlink():
        raise OSError(f"{what} requires a fresh export")
    env["CARGO_TARGET_DIR"] = str(directory)
    if name == REL01_BUILD and manifest["lab02_target"].endswith("-darwin"):
        env["RCH_WORKER"] = G2_WORKERS
    return env


def tell_times(name, since, ran):
    """Say how long a lane waited since the gate began and how long it ran. No verdict looks at this."""
    waited = max(0, time.monotonic() - since - ran)
    print("times=" + json.dumps(dict(lane=name, ran_s=round(ran), waited_s=round(waited))), flush=True)


def attempt_state(attempt):
    """What rch's journal says about an attempt, or None. Asking only reads: it starts, ends and frees nothing."""
    try:
        p = subprocess.run(["rch", "--json", "jobs", "show", attempt], timeout=30, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        answer = decode(p.stdout.decode())
        known = answer["data"]
        if (answer["success"] is True and known["local_wrapper_id"] == attempt
                and all(re.fullmatch("[a-z_]{1,40}", known[key]) for key in ("state", "phase"))):
            return dict(state=known["state"], phase=known["phase"], exit=known["exit_code"])
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, RecursionError):
        pass
    return None


def offload_end(said, log, rc):
    """The exit status that counts, and which of OFFLOAD_ENDS a request to rch had. `said` is rch's own receipt, `log` what
    came from the worker.

    A record, an attempt or a contradiction that is not exactly as rch writes it leaves the end unrecognized."""
    def ended(end, attempt, seen=None, status=rc):
        seen = seen or dict(state=None, phase=None)
        return status, dict(end=end, attempt=attempt, state=seen["state"], phase=seen["phase"])

    unknown = ended("unrecognized", None)
    try:
        receipt = decode(said.decode())
        if receipt.get("command") == "exec" and receipt.get("success") is False:
            details = receipt["error"]["details"]
            if found := RCH_SELECTION.match(details):
                # It has no worker, so there is no output and no exit status either.
                seen = attempt_state(found[1])
                if rc == 1 and seen and seen["exit"] is None and not WORKER_SPOKE.search(log):
                    return ended("selection_unconfirmed", found[1], seen)
            elif (found := RCH_RELEASE.match(details)) and rc == 1 and not COMMAND_FAILED.search(log):
                return ended("completion_unconfirmed", found[1], attempt_state(found[1]))
            return unknown
        outcome, where = receipt.get("outcome"), receipt.get("location")
        if outcome == "refused":
            refusal = receipt["refusal"]
            if (rc and refusal["command_started"] is False and refusal["evidence_conflict"] is False
                    and re.fullmatch(RCH_ATTEMPT, refusal["local_wrapper_id"])):
                return ended("refused", refusal["local_wrapper_id"])
            return unknown
        attempt = receipt["admission"]["local_wrapper_id"]
        if where != "remote" or not re.fullmatch(RCH_ATTEMPT, attempt):
            return unknown
        if outcome == "completed" and type(receipt["remote_exit_code"]) is int and receipt["remote_exit_code"] == rc:
            return ended("completed", attempt)
        if (outcome == "collection_error" and rc == receipt["remote_exit_code"] == 102
                and receipt["admission"]["terminal_acknowledged"] is True):
            # The command has ended, and its files did not come back. rch gives its status apart from its own. From 124 on
            # that can come from a time limit, which only text for people tells.
            status = receipt["payload_exit_code"]
            if type(status) is int and 0 < status < 124:
                return ended("completed", attempt, status=status)
            if type(status) is int and status == 0 and not COMMAND_FAILED.search(log):
                return ended("undelivered", attempt)
        # What the compiler or a test said before counts.
        if (outcome in OFFLOAD_STOPPED and rc and type(receipt["remote_exit_code"]) is int
                and receipt["remote_exit_code"] == rc and not COMMAND_FAILED.search(log)):
            return ended("stopped", attempt)
        # The journal keeps rch's own exit status here, not the command's, so only the log can contradict.
        if (outcome == "transport_error" and rc == 1 and RCH_LOST.findall(log)[-1:] == [attempt]
                and not COMMAND_FAILED.search(log)):
            return ended("completion_unconfirmed", attempt, attempt_state(attempt))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    return unknown


def check_end(ended, rc, log):
    """Refuse a saved end that offload_end cannot have written for this exit status and this log."""
    require(isinstance(ended, dict) and set(ended) == {"end", "attempt", "state", "phase"}
            and ended["end"] in OFFLOAD_ENDS, "malformed offload end")
    end, attempt, seen = ended["end"], ended["attempt"], [ended["state"], ended["phase"]]
    require(attempt is None if end == "unrecognized"
            else isinstance(attempt, str) and re.fullmatch(RCH_ATTEMPT, attempt) is not None, "invalid offload attempt")
    looked = all(isinstance(word, str) and re.fullmatch("[a-z_]{1,40}", word) for word in seen)
    require(looked if end == "selection_unconfirmed"
            else looked and end == "completion_unconfirmed" or seen == [None, None], "invalid offload state")
    require(rc is None or end in ("completed", "unrecognized") or (rc != 0 and rc == OFFLOAD_UNCONFIRMED.get(end, rc)),
            "offload end contradicts the exit status")
    require(end != "selection_unconfirmed" or not WORKER_SPOKE.search(log), "offload end contradicts the log")


def settled(rc, ended, log):
    """Whether the exit status is the command's own, as far as rch has said how the request ended."""
    if ended is None:
        return not RCH_UNCONFIRMED.search(log)
    return ended["end"] == "completed" or (ended["end"] == "unrecognized" and rc != 0)


def run_rch(command, timeout, env=None, cwd=None):
    """Run one `rch exec`: the output of the command, the exit status, and how rch says the request ended.

    With --json rch's receipt is all that its standard output carries. The command's output comes on the other stream,
    so nothing that a compiler or a test prints can pass for an end (fos-p0qo6)."""
    require(command[:2] == ["rch", "exec"], "expected an rch exec command")
    try:
        p = subprocess.run(["rch", "exec", "--json", *command[2:]], timeout=timeout, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    except subprocess.TimeoutExpired as exc:
        raise subprocess.TimeoutExpired(exc.cmd, exc.timeout, output=exc.stderr) from None
    log = p.stderr.decode(errors="replace")
    return log, *offload_end(p.stdout, log, p.returncode)


def unresolved(report):
    """A line for each lane that rch still owes an end: what was known when the lane ended, and how to ask again.

    Asking only reads. Whatever the answer is, this report and its verdict stay as they are."""
    return [f"inspect {row['target']}: {ended['end']}, state={ended['state']} phase={ended['phase']} then; "
            f"now `rch --json jobs show {ended['attempt']}`"
            for row in report["receipts"] if (ended := row.get("offload")) and ended["end"] in OFFLOAD_UNCONFIRMED]


def this_host():
    """The target triple of programs for this machine."""
    arch = platform.machine().replace("arm64", "aarch64")
    return arch + ("-apple-darwin" if sys.platform == "darwin" else "-unknown-linux-gnu")


def pace(file):
    """How many lanes may be with the build workers now, and whether a guest suite may start.

    That is OFFLOAD_AT_ONCE and yes. The workers and this machine are shared, so FOS_GATE_PACE can name a file with less,
    such as `builds=6 guests=0`. It is read again before each such lane, so it can change while the gate runs. It has to
    say both: whoever changes it empties it first, and an empty file must not mean yes."""
    if not file:
        return OFFLOAD_AT_ONCE, True
    text = Path(file).read_text()
    told = {name: int(value) for name, value in (word.split("=", 1) for word in text.split())}
    require(told.keys() == {"builds", "guests"} and 0 <= told["builds"] <= OFFLOAD_AT_ONCE and told["guests"] in (0, 1),
            f"FOS_GATE_PACE wants `builds=0..{OFFLOAD_AT_ONCE} guests=0|1`, not {text!r}")
    return told["builds"], bool(told["guests"])


def offload(name, command, manifest, paths, timeout, since=None, into=None):
    """Run one lane on the build workers. A refusal has started nothing, so it is asked again, up to OFFLOAD_TRIES.

    Only rch can say that nothing has started. Whatever else has no result stays as it is, and is not asked again.
    `timeout` is for the command on its worker, and rch ends it there. The time in the queue does not count.
    `into` is the folder for the products of a build that is no lane of the gate."""
    env = build_environment(name, manifest) | ({"CARGO_TARGET_DIR": str(into)} if into else {})
    queue = int(env.setdefault("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", str(OFFLOAD_QUEUE)))
    env.update(RCH_BUILD_TIMEOUT_SEC=str(timeout), RCH_TEST_TIMEOUT_SEC=str(timeout))
    asked = time.monotonic()
    since = asked if since is None else since
    for attempt in range(1, OFFLOAD_TRIES + 1):
        if not matching_overlay(paths):
            raise OSError("working overlay differs from staged tree")
        began = time.monotonic()
        # The limit here is for an rch that hangs. It leaves as much again for the way of the sources and the products.
        log, rc, ended = run_rch(command, queue + 2 * timeout, env)
        took = time.monotonic() - began
        refused = rc in OFFLOAD_REFUSED and ended["end"] == "refused"
        said = [line for line in log.splitlines() if refused and line.startswith("[RCH] ")]
        print(f"offloaded {name} try={attempt} exit={rc} {took:.0f}s {ended['end']}", *said[-1:], flush=True)
        if not refused or attempt == OFFLOAD_TRIES or time.monotonic() - asked >= queue:
            break
        if "requires a probe after budget release" in log:
            try:
                subprocess.run(["rch", "workers", "capabilities", "--refresh"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
        time.sleep(max(0, OFFLOAD_PAUSE - took))
    ran = RCH_RAN.findall(log)
    tell_times(name, since, float(ran[-1]) if ran else 0 if refused else took)
    if not matching_overlay(paths):
        return log + "\nworking overlay changed during transfer", None, ended
    return log, rc, ended


def execute(manifest, paths, *, timeout=1800, static_only=False, frame_only=False, agt01_only=False):
    records = []
    verified_lab02 = None
    verified_efi = {}
    verified_rel01 = None
    verified_programs = {}
    verified_web = None
    # Every QEMU lane boots the EFI this run built and verified, from the export.
    guests = frame.LANES | frame.NIC_LANES | frame.THREADS_LANES | frame.REL_LANES | frame.TIER0_LANES
    disks = frame.REL_LANES | frame.TIER0_LANES

    def is_local(name):
        return (name in ("fmt", mir.G2_LANE, LAB02_LANE, LAB10_LANE, WEB_LANE)
                or name in PYTHON_SUITES or name in guests or name in LOCAL_STATIC_G0_LANES)

    def skipped(name):
        if agt01_only and name != agt01.LANE:
            return "not executed in --agt01-only mode"
        if (frame_only and name not in frame.BUILDS and name not in frame.PROGRAMS and name not in guests
                and name != REL01_BUILD):
            return "not executed in --frame-only mode"
        if (static_only and name not in ("fmt", LAB10_LANE)
                and name not in PYTHON_SUITES and name not in LOCAL_STATIC_G0_LANES):
            return "not executed in --static-only mode"
        return None

    # Nothing that this run starts may see the file. The gate's own tests start such runs too.
    paced = os.environ.pop("FOS_GATE_PACE", None)
    pace(paced)  # A file that says nothing usable ends the run here. Later it holds the lanes back until it does.
    out, turn = set(), threading.Lock()

    def hold(name):
        """Wait until the pace has room for this lane."""
        told = False
        while True:
            with turn:
                try:
                    builds, may_boot = pace(paced)
                except (OSError, ValueError):
                    builds, may_boot = 0, False
                if may_boot if name in guests else len(out) < builds:
                    out.update({name} - guests.keys())
                    return
            if name in guests and not told:
                told = True
                print(f"waiting {name}: FOS_GATE_PACE holds the guests back", flush=True)
            time.sleep(PACE_PAUSE)

    def run_there(name, command):
        hold(name)
        try:
            return offload(name, command, manifest, paths, timeout, since)
        finally:
            with turn:
                out.discard(name)

    def run_here(name, command, cwd=ROOT, env=None):
        print(f"running {name}", flush=True)
        # unittest owns stderr. Diagnostic stdout, including a partial
        # line at interruption, must never create or obscure a verdict.
        stderr = subprocess.PIPE if name in PYTHON_SUITES else subprocess.STDOUT
        limit = timeout * GUESTS_TAKE if name in guests else timeout
        began = time.monotonic()
        try:
            return subprocess.run(command, cwd=cwd, timeout=limit, stdout=subprocess.PIPE, stderr=stderr, env=env)
        finally:
            tell_times(name, since, time.monotonic() - began)

    # The build workers take several lanes at once. This machine runs a few Python suites side by side, and
    # then its other lanes one after the other, each after the builds whose products it uses.
    since = time.monotonic()
    pool, here = ThreadPoolExecutor(OFFLOAD_AT_ONCE), ThreadPoolExecutor(SUITES_AT_ONCE)
    asked = [(name, command) for name, command in manifest["commands"].items() if not skipped(name)]
    offloaded = {name: pool.submit(run_there, name, command) for name, command in asked if not is_local(name)}
    suites = {name: here.submit(run_here, name, command) for name, command in asked if name in PYTHON_SUITES}
    for name, command in manifest["commands"].items():
        if reason := skipped(name):
            records.append(record(manifest, name, None, reason))
            continue
        ended = None
        try:
            env, cwd = None, ROOT
            arch = frame.BUILDS.get(name) or frame.PROGRAMS.get(name)
            if name in guests:
                arch = guests[name]
                if arch in verified_efi:
                    hold(name)
                if arch not in verified_efi or efi_product(arch) != verified_efi[arch]:
                    raise OSError("EFI unavailable or changed")
                env = {**os.environ, "FOS_FRAME_RUN": manifest["run"], "FOS_SOURCE_TREE": manifest["tree"]}
            if name in (LAB02_BUILD, LAB02_LANE):
                bin_dir = ROOT / LAB02_DIR / manifest["lab02_target"] / "debug"
                if name == LAB02_LANE:
                    if not verified_lab02 or verified_lab02 != lab02_products(bin_dir):
                        raise OSError("LAB.02 products unavailable or changed")
                    cwd = bin_dir
            if name in disks and (
                    not verified_rel01 or rel01_product(manifest["lab02_target"]) != verified_rel01):
                raise OSError("fos-image unavailable or changed")
            if name in frame.REL_LANES and (
                    arch not in verified_programs or program_product(arch) != verified_programs[arch]):
                raise OSError("Linux program unavailable or changed")
            if name == WEB_LANE:
                if not verified_web or web_products() != verified_web:
                    raise OSError("the website's kernel unavailable or changed")
                cwd = ROOT / "web"
                # In the shell of an agent bun leaves out the tests that pass.
                env = {key: value for key, value in os.environ.items() if key not in ("AGENT", "CLAUDECODE", "REPL_ID")}
                env.update(FOS_ENGINE=str(ROOT / WEB_DIR / "wasm32-wasip1/release"), NO_COLOR="1")
            if name == mir.G2_LANE:
                env = {**os.environ, "FOS_GENMC_RUN": manifest["run"],
                       "RCH_BUILD_SOURCE": manifest["tree"]}
            if name in offloaded:
                log, rc, ended = offloaded[name].result()
            else:
                if name not in suites:
                    wait(suites.values())
                p = suites[name].result() if name in suites else run_here(name, command, cwd, env)
                output = p.stderr if name in PYTHON_SUITES else p.stdout
                log, rc = output.decode(errors="replace"), p.returncode
            if name in frame.BUILDS and rc == 0:
                digest = efi_product(arch)
                if not digest or not verify_source(log, command, manifest["files"]):
                    rc = None
                else:
                    verified_efi[arch] = digest
                    log += "\nrow=efi " + digest
            if name in guests and efi_product(arch) != verified_efi[arch]:
                rc = 1
            if name in disks and rel01_product(manifest["lab02_target"]) != verified_rel01:
                rc = 1
            if name in frame.REL_LANES and program_product(arch) != verified_programs[arch]:
                rc = 1
            if name == WEB_LANE and web_products() != verified_web:
                rc = 1
            if name == WEB_BUILD and rc == 0:
                verified_web = web_products()
                if not verified_web or not verify_source(log, command, manifest["files"]):
                    rc = verified_web = None
                else:
                    log = "\n".join([log, *web_rows(verified_web)])
            if name in frame.PROGRAMS and rc == 0:
                digest = program_product(arch)
                if not digest or not verify_source(log, command, manifest["files"]):
                    rc = None
                else:
                    verified_programs[arch] = digest
                    log += "\nrow=linux-program " + digest
            if name == REL01_BUILD and rc == 0:
                digest = rel01_product(manifest["lab02_target"])
                if not digest or not verify_source(log, command, manifest["files"]):
                    rc = None
                else:
                    verified_rel01 = digest
                    log += "\nrow=rel01-build " + digest
            if name == LAB02_BUILD and rc == 0:
                # The export starts without build products. Bind the names in
                # order and compare them to both attempts, including offline.
                hashes = lab02_products(bin_dir)
                if not hashes or not verify_source(log, command, manifest["files"]):
                    rc = None
                else:
                    verified_lab02 = hashes
                    log += "\nrow=lab02-build " + " ".join(hashes)
        except subprocess.TimeoutExpired as exc:
            output = exc.stderr if name in PYTHON_SUITES else exc.stdout
            log, rc = (output or b"").decode(errors="replace") + "\nrunner timeout", None
        except OSError as exc:
            log, rc = str(exc), None
        records.append(record(manifest, name, rc, log, ended))
        if rc != 0:
            print(f"{name} exit={rc}", file=sys.stderr)
    pool.shutdown()
    here.shutdown()
    return dict(manifest=manifest, receipts=records)


def lab02_commands(remote, tree, run, target):
    """Build a matched driver/replayer pair and run inside the exported target directory."""
    require(remote[-2:] == ["--", "cargo"], "unexpected remote command")
    require(re.fullmatch(r"(x86_64|aarch64)-(unknown-linux-gnu|apple-darwin)", target),
            "unsupported LAB.02 host")
    if target.endswith("-darwin"):
        build = remote[:-2] + ["--worker", G2_WORKER, "--", "cargo", "zigbuild"]
    else:
        build = remote + ["build"]
    build += ["--bins", "--target", target, "--locked", "--offline", "-p", "fos-lab",
              "-j", "1", "--config", "unstable.build-dir-new-layout=false"]
    lane = ["python3", "-IB", "../../../scripts/test_lab02_e2e.py",
            "--tree", tree, "--target", target, "--fresh-run", run]
    return build, lane


def rel01_build_command(remote, target):
    """The host fos-image that builds and verifies the REL.01 disks, from the selected tree."""
    require(remote[-2:] == ["--", "cargo"], "unexpected remote command")
    require(re.fullmatch(r"(x86_64|aarch64)-(unknown-linux-gnu|apple-darwin)", target),
            "unsupported REL.01 host")
    return remote + [
        "zigbuild" if target.endswith("-darwin") else "build", "--bin", "fos-image", "-j", "2",
        "--target", target, "--manifest-path", "crates/tools/fos-image/Cargo.toml",
        "--locked", "--offline", "--config", "unstable.build-dir-new-layout=false",
    ]


def g2_commands(remote):
    """Cross-build the host verifier from the selected tree, then run G2 against it."""
    require(remote[-2:] == ["--", "cargo"], "unexpected remote command")
    build = remote + [
        "zigbuild", "--bins", "-j", "2",
        "--target", "aarch64-apple-darwin", "--manifest-path", "crates/lab/fos-mir-gate/Cargo.toml",
        "--locked", "--offline", "--config", "unstable.build-dir-new-layout=false",
    ]
    return build, ["python3", "-B", "scripts/test_gov09_g2_e2e.py", "--bin", G2_BIN]


def remote_cargo(args):
    paths = [p for p in git("diff", "--no-renames", "--name-only", "-z",
                            args.base, args.tree).split("\0") if p]
    require(args.mode == "staged" or not paths, "unexpected committed overlay")
    remote = ["rch", "exec", "--require-remote", "--base", args.base,
              "--clean-overlay", "--source-content-receipt"]
    if not paths:
        remote.append("--no-overlay")
    for path in paths:
        remote.extend(["--overlay-path", path])
    remote.extend(["--", "cargo"])
    return remote, paths


def python_suite_command(path, suite, *opts):
    return ["python3", "-B", "scripts/landing_gate.py", "--run-python-suite", path, suite, *opts]


def run_python_suite(argv):
    """Run one frozen unittest.TestCase with isolated stderr and single-line terminal verdicts (fos-vqa0s)."""
    if len(argv) < 2:
        sys.stderr.write("usage: --run-python-suite <relative_path> <suite_name> [opts...]\n")
        return 2
    rel_path, suite_name, *opts = argv
    if not suite_name.isidentifier():
        sys.stderr.write(f"invalid suite name: {suite_name}\n")
        return 2
    root_resolved = ROOT.resolve()
    rel_parts = Path(rel_path).parts
    if not rel_parts or Path(rel_path).is_absolute() or ".." in rel_parts:
        sys.stderr.write(f"refusing non-relative suite: {rel_path}\n")
        return 2
    cur = ROOT
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            sys.stderr.write(f"refusing symlink suite: {rel_path}\n")
            return 2
    raw_path = ROOT / rel_path
    target_path = raw_path.resolve()
    if not target_path.is_file() or not target_path.is_relative_to(root_resolved):
        sys.stderr.write(f"missing or escaping suite: {rel_path}\n")
        return 2

    # Claim fd 2 exclusively for real unittest callback verdicts; redirect fd 2 and sys.stderr
    # so fixture output, diagnostic prints, assertion text, and child stderr cannot forge or leak.
    verdict_fd = os.dup(2)
    verdict_stream = os.fdopen(verdict_fd, "w", encoding="utf-8", buffering=1)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 2)
    finally:
        os.close(devnull_fd)
    sys.stderr = io.StringIO()
    sys.argv = [str(target_path), *opts]

    class _GateUnitResult(unittest.TestResult):
        def __init__(self, stream, owner):
            super().__init__(stream=stream, descriptions=False, verbosity=2)
            self.buffer = True
            self._verdict_stream = stream
            self._owner = owner
            self._seen_failed = set()

        def _label(self, test):
            method = getattr(test, "_testMethodName", None)
            if not isinstance(method, str) or not re.fullmatch(r"test_\w+", method):
                return None
            return f"{method} (__main__.{self._owner}.{method})"

        def _emit(self, test, status):
            label = self._label(test)
            if label is None:
                return
            self._verdict_stream.write(f"{label} ... {status}\n")
            self._verdict_stream.flush()

        def addSuccess(self, test):
            super().addSuccess(test)
            self._emit(test, "ok")

        def addFailure(self, test, err):
            super().addFailure(test, err)
            if id(test) not in self._seen_failed:
                self._seen_failed.add(id(test))
                self._emit(test, "FAIL")

        def addError(self, test, err):
            super().addError(test, err)
            if id(test) not in self._seen_failed:
                self._seen_failed.add(id(test))
                self._emit(test, "ERROR")

        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err is not None and id(test) not in self._seen_failed:
                self._seen_failed.add(id(test))
                status = "FAIL" if issubclass(err[0], test.failureException) else "ERROR"
                self._emit(test, status)

        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            if id(test) not in self._seen_failed:
                self._seen_failed.add(id(test))
                self._emit(test, "unexpected success")

        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            # Never emit skip reason text (prevents canary/user text leakage);
            # `skipped` does not match UNIT_RESULT and cannot pass python_controls().
            self._emit(test, "skipped")

        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            self._emit(test, "expected failure")

    try:
        spec = importlib.util.spec_from_file_location("__fos_python_suite__", str(target_path))
        if spec is None or spec.loader is None:
            return 2
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, suite_name, None)
        if not (isinstance(cls, type) and issubclass(cls, unittest.TestCase)):
            return 2
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
        result = _GateUnitResult(verdict_stream, suite_name)
        t0 = time.monotonic()
        suite.run(result)
        elapsed = time.monotonic() - t0
        noun = "test" if result.testsRun == 1 else "tests"
        verdict_stream.write(f"Ran {result.testsRun} {noun} in {elapsed:.3f}s\n\n")
        clean_ok = (
            result.wasSuccessful()
            and not result.skipped
            and not result.expectedFailures
            and result.testsRun > 0
        )
        verdict_stream.write("OK\n" if clean_ok else "FAILED\n")
        verdict_stream.flush()
        return 0 if result.wasSuccessful() else 1
    finally:
        verdict_stream.close()


def build_manifest(base, tree, mode, run, lab02_target, remote, *,
                   missing=None, verifiers=None):
    """Build and validate a complete landing manifest against the frozen obligations."""
    require(mode in ("committed", "staged"), "invalid gate mode")
    staged = mode == "staged"
    missing_map = G0 if missing is None else missing
    verifier_map = (
        product_g0_verifiers(tree=tree, run=run, remote=remote)
        if verifiers is None else verifiers
    )
    flags = ["--workspace", "--locked", "--offline", "-j", "2"]
    commands = {
        **{name: python_suite_command(path, suite, *opts)
           for name, (path, suite, _, *opts) in PYTHON_SUITES.items()},
        "fmt": ["python3", "-IB", "scripts/check_format.py"],
        "check": remote + ["check", *flags, "--all-targets"],
        "clippy": remote + ["clippy", *flags, "--all-targets", "--", "-D", "warnings"],
    }
    commands["cargo-test"] = remote + ["test", *flags, "--no-fail-fast",
                                        "--config", f'env.FOS_GOV01_RUN="{run}"', "--", "--show-output"]
    commands[LAB10_LANE] = ["python3", "-IB", "scripts/test_lab10_e2e.py", "--tree", tree,
                            "--lane", "bounded-readiness", "--landing-run", run]
    commands[LAB02_BUILD], commands[LAB02_LANE] = lab02_commands(
        remote, tree, run, lab02_target)
    for name, isa in frame.LANES.items():
        commands["efi-" + isa] = remote + frame.efi_build(isa)
        commands[name] = ["python3", "-IB", frame.script(isa), "--efi", frame.product(isa)]
    for name, isa in frame.NIC_LANES.items():
        commands[name] = ["python3", "-IB", frame.NIC_SCRIPT, "--arch", isa, "--efi", frame.product(isa)]
    for name, isa in frame.THREADS_LANES.items():
        commands[name] = ["python3", "-IB", frame.THREADS_SCRIPT, "--arch", isa, frame.THREADS_EFI[isa], frame.product(isa)]
    commands[REL01_BUILD] = rel01_build_command(remote, lab02_target)
    for name, isa in frame.PROGRAMS.items():
        commands[name] = remote + frame.program_build(isa)
    for name, isa in frame.REL_LANES.items():
        commands[name] = ["python3", "-IB", frame.REL_SCRIPT, "--bin", rel01_bin(lab02_target),
                          "--arch", isa, "--efi", frame.product(isa), "--program", frame.program(isa)]
    for name, isa in frame.TIER0_LANES.items():
        commands[name] = ["python3", "-IB", frame.TIER0_SCRIPT, "--bin", rel01_bin(lab02_target),
                          f"--efi-{isa}", frame.product(isa)]
    # This isolated package has its own workspace and lock. Gate every target
    # and clippy, leaving only the kit-dependent live GenMC test ignored.
    commands["fos-mir-gate-clippy"] = remote + [
        "clippy", "--manifest-path", "crates/lab/fos-mir-gate/Cargo.toml",
        "--locked", "--offline", "-j", "2", "--all-targets", "--", "-D", "warnings",
    ]
    commands[mir.LANE] = remote + [
        "test", "--manifest-path", "crates/lab/fos-mir-gate/Cargo.toml",
        "--locked", "--offline", "-j", "2", "--no-fail-fast",
        "--config", f'env.FOS_MIR_RUN="{run}"', "--", "--show-output",
    ]
    commands[G2_BUILD], commands[mir.G2_LANE] = g2_commands(remote)
    commands.update(isolated_commands(remote))
    commands.update(web_commands(remote))
    commands[gov02.LANE] = remote + [
        "test", "--locked", "--offline", "-j", "2", "-p", "registry-check",
        "--test", "gov02_e2e", "--config", f'env.FOS_GOV02_RUN="{run}"',
        "--", "--show-output",
    ]
    commands[agt01.LANE] = remote + [
        "test", "--manifest-path", "crates/tools/nervec/Cargo.toml",
        "--locked", "--offline", "-j", "1", "--test", "agt01_e2e",
        "--config", f'env.FOS_AGT01_RUN="{run}"', "--", "--show-output",
    ]
    for name, verifier in verifier_map.items():
        producer = verifier.get("producer", name)
        require(producer not in commands, f"duplicate producer command {producer}")
        require("command" in verifier and isinstance(verifier["command"], list) and verifier["command"],
                f"missing producer command definition for {name}")
        commands[producer] = list(verifier["command"])
    mir_harnesses, mir_ignored = mir_inventory(mir_cargo_metadata())
    unreviewed = unreviewed_workspaces()
    require(not unreviewed, f"unreviewed separate Cargo workspaces {unreviewed}")
    isolated = {crate: dict(fixtures=freeze_isolated(crate), harnesses=isolated_inventory(
                    crate, cargo_metadata(ROOT / "crates" / spec["root"] / "Cargo.toml")))
                for crate, spec in ISOLATED.items()}
    validate_isolated_manifest(isolated, require_all=True, commands=commands)
    suites = [s for c in isolated.values() for s in c["fixtures"]]
    require(len(suites) == len(set(suites))
            and set(suites).isdisjoint([*TARGETS, *MIR_TARGETS, *commands]), "ambiguous suite name")
    lanes = subjects(staged, missing=missing_map, verifiers=verifier_map, mode=mode)
    partition_obligations(
        FROZEN_OBLIGATIONS, lanes, commands, staged=staged,
        missing=missing_map, verifiers=verifier_map, mode=mode, require_commands=True,
    )
    return dict(
        tree=tree, base=base, mode=mode, run=run, lab02_target=lab02_target,
        harnesses=inventory(cargo_metadata()), isolated=isolated,
        mir_harnesses=mir_harnesses,
        mir_ignored=mir_ignored,
        mir_fixtures=freeze_mir(),
        mir_inputs=mir_fixtures.fixture_digests(run),
        mir_lock=sha(ROOT / "crates/lab/fos-mir-gate/Cargo.lock"),
        gov02_inputs=gov02_fixtures.fixture_digests(run),
        agt01_inputs=agt01_fixtures.fixture_digests(ROOT / "nerve/lease.nerve"),
        lock=sha(ROOT / "Cargo.lock"), commands=commands, fixtures=freeze(), web=freeze_web(), web_older=web_older(),
        files=exported_files(), subjects=lanes,
        obligations=freeze_obligations(FROZEN_OBLIGATIONS, staged=staged),
    )


def announce(results):
    """Print each verdict and their counts. `gate_runs.py` reads these lines. Returns the exit code."""
    for name, result in results.items():
        print(f"{result}  {name}")
    counts = Counter(results.values())
    print("  ".join(f"{key}={counts[key]}" for key in (PASS, FAIL, MISSING)))
    return verdict(list(results.values()))


def main():
    if sys.argv[1:2] == ["--run-python-suite"]:
        return run_python_suite(sys.argv[2:])
    parser = argparse.ArgumentParser()
    parser.add_argument("base")
    parser.add_argument("tree")
    parser.add_argument("mode", choices=["committed", "staged"])
    parser.add_argument("--g1-invariants", action="store_true",
                        help="also judge the cumulative Appendix C checks from this run")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--verify", type=Path)
    selection.add_argument("--static-only", action="store_true",
                           help="run local checks without builds, retaining every required lane")
    selection.add_argument("--frame-only", action="store_true",
                           help="build and boot both EFI targets, retaining every required lane")
    selection.add_argument("--agt01-only", action="store_true",
                           help="run the AGT.01 Nerve lane only, retaining every required lane")
    args = parser.parse_args()
    remote, paths = remote_cargo(args)
    if args.verify:
        report = decode(args.verify.read_text())
        run = str(uuid.UUID(args.verify.stem))
        lab02_target = report["manifest"]["lab02_target"]
    else:
        run = str(uuid.uuid4())
        lab02_target = this_host()
    manifest = build_manifest(args.base, args.tree, args.mode, run, lab02_target, remote)
    if args.g1_invariants:
        g1_inv.attach(manifest)
    print(f"tree={args.tree} mode={args.mode} run={run}", flush=True)
    if not args.verify:
        report = execute(manifest, paths, static_only=args.static_only,
                         frame_only=args.frame_only, agt01_only=args.agt01_only)
        dest = ROOT / f"{run}.json"
        with dest.open("x") as f:
            json.dump(report, f)
        print(f"report={dest}")
    results = judge(manifest, report)
    for line in unresolved(report):
        print(line)
    for name, isa in frame.LANES.items():
        if results[name] == PASS:
            print(f"{name} native guests={len(frame.CASES[isa])} passed={len(frame.CASES[isa])}")
    if results[LAB10_LANE] == PASS:
        print(f"lab10 bounded cases={len(LAB10_FAULTS)} passed={len(LAB10_FAULTS)}")
    if results[LAB02_LANE] == PASS:
        print("lab02 fresh schedules=8 attempts=2 steps=1024")
    if results[WEB_LANE] == PASS:
        cases = sum(len(row["cases"]) for row in manifest["web"].values())
        print(f"website kernel cases={cases} passed={cases}, web/{WEB_UNRUN} did not run")
    for name in manifest["web_older"]:
        print(f"web/engine/{name}.wasm was made of other sources than these, `bun run engine` makes it again")
    if results[mir.LANE] == PASS:
        print(f"gov09 cases={len(mir.CASES)} passed={len(mir.CASES)}")
    if results.get("gov09_g1_e2e") == PASS:
        print(f"gov09_g1 cases={len(mir.G1_CASES)} passed={len(mir.G1_CASES)}")
    if results.get(mir.G2_LANE) == PASS:
        print(f"gov09_g2 cases={len(mir.G2_CASES)} passed={len(mir.G2_CASES)}")
    if results[gov02.LANE] == PASS:
        print(f"gov02 cases={len(gov02.CASES)} passed={len(gov02.CASES)}")
    if results[agt01.LANE] == PASS:
        print(f"agt01 cases={len(agt01.CASES)} passed={len(agt01.CASES)}")
    if results.get(g0_spec.OBLIGATION) == PASS:
        print(f"g0-specs cases={len(g0_spec.CASES)} passed={len(g0_spec.CASES)}")
    if results.get(g0_inv.OBLIGATION) == PASS:
        print(f"g0-invariants cases={len(g0_inv.CASES)} passed={len(g0_inv.CASES)}")
    if (g0_inv.OBLIGATION in results
            and manifest["subjects"].get(g0_inv.OBLIGATION, {}).get("checker") == g0_inv.CHECKER):
        inv_audit = invariant_execution_audit(manifest, results, report=report)
        for inv_row in inv_audit["rows"]:
            print("row=g0-invariant-join " + json.dumps(inv_row, sort_keys=True))
        print("row=g0-invariant-join-summary " + json.dumps(inv_audit["summary"], sort_keys=True))
        if args.g1_invariants:
            receipts, problem = _extract_receipt_index(manifest, report)
            require(problem is None, f"invalid G1 receipts: {problem}")
            cumulative = g1_inv.audit(ROOT, manifest, receipts, results, inv_audit,
                                      _parse_harness_test_outcomes)
            results["Appendix C cumulative G1 executions"] = cumulative["verdict"]
            print("row=g1-invariant-join " + json.dumps(cumulative, sort_keys=True))
    if results.get(nuc_diff.OBLIGATION) == PASS:
        print(f"nuc-diff cases={len(nuc_diff.CASES)} passed={len(nuc_diff.CASES)}")
    if results.get(lab04.OBLIGATION) == PASS:
        print(f"lab04 cases={len(lab04.CASES)} passed={len(lab04.CASES)}")
    if results.get(lab09.OBLIGATION) == PASS:
        print(f"lab09 cases={len(lab09.CASES)} passed={len(lab09.CASES)}")
    return announce(results)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as error:
        sys.exit(f"invalid gate inputs: {error}")
