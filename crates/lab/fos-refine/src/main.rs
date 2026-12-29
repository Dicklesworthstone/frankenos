//! Runnable CLI harness for `fos-refine` (`NUC.01/02` differential + `LAB.04` kernel oracles).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::env;
use std::process::{Command, ExitCode};

fn source_tree_id() -> String {
    Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

use fos_refine::nuc13::{
    DEFAULT_CAMPAIGN_SEEDS, DEFAULT_DERIVE_SEEDS, run_fos_2sxk_integrated_lab_campaign,
    run_fos_7lj5_derive_differential, run_fos_mowf_stale_and_forged_differential,
    run_nuc13_negative_controls,
};
use fos_refine::{
    OBJECTS_V1_SEEDS, OBJECTS_V1_STEPS, TARGET_IDENTITY, minimal_objects_v1_divergence,
    run_cancel_severity_differential, run_funded_guests_grace_differential,
    run_hand_worked_and_seeded_faults, run_objects_v1_differential, run_objects_v1_seed_records,
};

fn run(args: &[String]) -> Result<(), String> {
    match args.get(1).map(String::as_str) {
        Some("hand-worked") if args.len() == 2 => run_hand_worked_and_seeded_faults().map(|slots| {
            println!(
                "{{\"check\":\"hand-worked-diff\",\"status\":\"passed\",\"page_sizes\":[4096,16384],\"buffer_requests_per_profile\":{},\"registered_slots\":{slots:?},\"empty_rights_intersection_verified\":true,\"seeded_faults_caught\":[\"RefusalMutated\",\"Rights\",\"Settlement\",\"Budget\",\"Quiescence\",\"Ownership\",\"Authority\",\"WrongGranule\"]}}",
                fos_lab::BUFFER_REQUESTS.len()
            );
        }),
        Some("funded-guests-grace") if args.len() == 2 => run_funded_guests_grace_differential().map(|()| {
            println!(
                "{{\"check\":\"funded-guests-grace-diff\",\"status\":\"passed\",\"oracle_obligation_leaked_verified\":true}}"
            );
        }),
        Some("cancel-severity") if args.len() <= 3 => {
            let source_tree = source_tree_id();
            let seeds = args
                .get(2)
                .map(|s| s.parse::<u64>())
                .transpose()
                .map_err(|_| "expected an unsigned integer seed count")?
                .unwrap_or(256);
            if seeds == 0 {
                println!(
                    "{{\"check\":\"cancel-severity-diff\",\"status\":\"did-not-run\",\"source_tree\":{source_tree:?},\"embedding\":\"Simulated\",\"target\":\"{TARGET_IDENTITY}\",\"inputs_or_seed\":\"seeds=0\",\"expected\":\"seeds >= 1\",\"observed\":\"zero cases\",\"cases_total\":0,\"cases_passed\":0,\"cases_failed\":0,\"first_divergence\":\"zero seeds configured\",\"replay_cmd\":\"fos-refine cancel-severity 256\"}}"
                );
                return Err("__DID_NOT_RUN__".into());
            }
            match run_cancel_severity_differential(seeds) {
                Ok(st) => {
                    println!(
                        "{{\"check\":\"cancel-severity-diff\",\"status\":\"passed\",\"source_tree\":{source_tree:?},\"embedding\":\"Simulated\",\"target\":\"{TARGET_IDENTITY}\",\"inputs_or_seed\":\"seeds=0..{}\",\"expected\":\"11 Plan 7.7 kinds aligned, shutdown-during-user-cancel + permutations zero divergences\",\"observed\":\"{}/{} cases passed, {} permutation checks\",\"cases_total\":{},\"cases_passed\":{},\"cases_failed\":0,\"table_kinds_verified\":{},\"shutdown_during_user_cancel_verified\":{},\"first_wins_control_rejected\":{},\"first_divergence\":null,\"replay_cmd\":\"fos-refine cancel-severity {}\"}}",
                        st.seeds,
                        st.total_cases,
                        st.total_cases,
                        st.permutation_checks,
                        st.total_cases,
                        st.total_cases,
                        st.table_kinds_verified,
                        st.shutdown_during_user_cancel_verified,
                        st.first_wins_control_rejected,
                        st.seeds
                    );
                    Ok(())
                }
                Err(msg) => {
                    println!(
                        "{{\"check\":\"cancel-severity-diff\",\"status\":\"failed\",\"source_tree\":{source_tree:?},\"embedding\":\"Simulated\",\"target\":\"{TARGET_IDENTITY}\",\"inputs_or_seed\":\"seeds=0..{seeds}\",\"expected\":\"11 Plan 7.7 kinds aligned, shutdown-during-user-cancel + permutations zero divergences\",\"observed\":{msg:?},\"cases_total\":1,\"cases_passed\":0,\"cases_failed\":1,\"first_divergence\":{msg:?},\"replay_cmd\":\"fos-refine cancel-severity {seeds}\"}}"
                    );
                    Err(msg)
                }
            }
        }
        Some("objects-v1") if args.len() <= 4 => {
            let seeds = args
                .get(2)
                .map(|s| s.parse::<u64>())
                .transpose()
                .map_err(|_| "expected an unsigned integer seed count")?
                .unwrap_or(OBJECTS_V1_SEEDS);
            let page_size = args
                .get(3)
                .map(|s| s.parse::<u32>())
                .transpose()
                .map_err(|_| "expected page size 4096 or 16384")?
                .unwrap_or(4096);
            run_objects_v1_differential(seeds, page_size)
                .map(|stats| {
                    println!(
                        "{{\"check\":\"objects-v1-diff\",\"status\":\"passed\",\"page_size\":{page_size},\"seed_start\":0,\"seeds\":{},\"steps_per_seed\":{OBJECTS_V1_STEPS},\"total_steps\":{},\"commits\":{},\"aborts\":{},\"home_first_revoked\":{},\"receiver_first_stale\":{},\"divergences\":0,\"oracle_faults\":0,\"target\":\"{TARGET_IDENTITY}\",\"permitted_divergences\":[],\"coverage_sha256\":\"{}\"}}",
                        stats.seeds,
                        stats.total_steps,
                        stats.commits,
                        stats.aborts,
                        stats.home_first_revoked,
                        stats.receiver_first_stale,
                        stats.coverage_hex()
                    );
                })
                .map_err(|d| {
                    // Replay the shrunk input that still diverges preserving cause (`fos-93u`/`fos-ldap6`).
                    let minimal = minimal_objects_v1_divergence(d.seed, page_size)
                        .map(|(ops, m)| {
                            format!(
                                "{} ops {ops:?} first differing at step {} kind={} op={:?}",
                                ops.len(),
                                m.step,
                                m.kind.as_str(),
                                m.op
                            )
                        });
                    format!(
                        "divergence kind={} page_size={} seed={} step={} op={:?} expected={} observed={}: {}; minimal replay: {}",
                        d.kind.as_str(),
                        d.page_size,
                        d.seed,
                        d.step,
                        d.op,
                        d.expected_transition,
                        d.observed_transition,
                        d.detail,
                        minimal.unwrap_or_else(|| "did not reproduce".into())
                    )
                })
        }
        Some("seed-records") if args.len() == 4 => {
            let seeds = args[2]
                .parse::<u64>()
                .map_err(|_| "expected an unsigned integer seed count")?;
            let page_size = args[3]
                .parse::<u32>()
                .map_err(|_| "expected page size 4096 or 16384")?;
            let (records, stats) = run_objects_v1_seed_records(seeds, page_size)
                .map_err(|d| format!("kind={} seed={} step={}: {}", d.kind.as_str(), d.seed, d.step, d.detail))?;
            let rows: Vec<String> = records
                .iter()
                .map(|r| {
                    format!(
                        "{{\"seed\":{},\"steps\":{},\"chain_sha256\":\"{}\",\"committed\":{},\"home_first_revoked\":{}}}",
                        r.seed,
                        r.steps,
                        r.chain_hex(),
                        r.committed,
                        r.home_first_revoked
                    )
                })
                .collect();
            println!(
                "{{\"check\":\"objects-v1-seed-records\",\"status\":\"passed\",\"page_size\":{page_size},\"seed_start\":0,\"seeds\":{},\"steps_per_seed\":{OBJECTS_V1_STEPS},\"total_steps\":{},\"commits\":{},\"aborts\":{},\"home_first_revoked\":{},\"receiver_first_stale\":{},\"target\":\"{TARGET_IDENTITY}\",\"permitted_divergences\":[],\"coverage_sha256\":\"{}\",\"seed_records\":[{}]}}",
                stats.seeds,
                stats.total_steps,
                stats.commits,
                stats.aborts,
                stats.home_first_revoked,
                stats.receiver_first_stale,
                stats.coverage_hex(),
                rows.join(",")
            );
            Ok(())
        }
        Some("nuc13") => match args.get(2).map(String::as_str) {
            Some("derive-diff") if args.len() <= 4 => {
                let seeds = args
                    .get(3)
                    .map(|s| s.parse::<u64>())
                    .transpose()
                    .map_err(|_| "expected unsigned seed count")?
                    .unwrap_or(DEFAULT_DERIVE_SEEDS);
                run_fos_7lj5_derive_differential(seeds)
                    .map(|st| {
                        println!(
                            "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"nuc13-derive-diff\",\"seeds\":{},\"total_derivations\":{},\"strict_refusals\":{},\"strict_accepts\":{},\"depth_refusals\":{},\"divergences\":0}}",
                            st.seeds,
                            st.total_derivations,
                            st.strict_refusals,
                            st.strict_accepts,
                            st.depth_refusals
                        );
                    })
                    .map_err(|d| format!("{d:?}"))
            }
            Some("stale-forged-diff") if args.len() == 3 => {
                run_fos_mowf_stale_and_forged_differential()
                    .map(|()| {
                        println!(
                            "{{\"status\":\"passed\",\"unit\":\"fos-mowf\",\"case\":\"nuc13-stale-forged-diff\",\"slot_reuse_fenced\":true,\"replacement_budget_preserved\":true,\"forged_wire_rejected\":true,\"noncanonical_tail_rejected\":true,\"policy_epoch_fenced\":true,\"divergences\":0}}"
                        );
                    })
                    .map_err(|d| format!("{d:?}"))
            }
            Some("lab-campaign") if args.len() <= 4 => {
                let seeds = args
                    .get(3)
                    .map(|s| s.parse::<u64>())
                    .transpose()
                    .map_err(|_| "expected unsigned seed count")?
                    .unwrap_or(DEFAULT_CAMPAIGN_SEEDS);
                run_fos_2sxk_integrated_lab_campaign(seeds)
                    .map(|st| {
                        println!(
                            "{{\"status\":\"passed\",\"unit\":\"fos-2sxk\",\"case\":\"nuc13-lab-campaign\",\"seeds\":{},\"total_steps\":{},\"delegations_adopted\":{},\"charges_succeeded\":{},\"budget_exhaustions\":{},\"cancellations\":{},\"slot_reuses\":{},\"oom_adopt_checks\":{},\"oom_enter_checks\":{},\"divergences\":0}}",
                            st.seeds,
                            st.total_steps,
                            st.delegations_adopted,
                            st.charges_succeeded,
                            st.budget_exhaustions,
                            st.cancellations,
                            st.slot_reuses,
                            st.oom_adopt_checks,
                            st.oom_enter_checks
                        );
                    })
                    .map_err(|d| format!("{d:?}"))
            }
            Some("negative-controls") if args.len() == 3 => run_nuc13_negative_controls()
                .map(|st| {
                    println!(
                        "{{\"status\":\"passed\",\"unit\":\"fos-2sxk\",\"case\":\"nuc13-negative-controls\",\"controls_passed\":{},\"undetected_faults\":0}}",
                        st.controls_passed
                    );
                })
                .map_err(|d| format!("{d:?}")),
            _ => Err(
                "usage: fos-refine nuc13 <derive-diff [seeds]|stale-forged-diff|lab-campaign [seeds]|negative-controls>"
                    .into(),
            ),
        },
        _ => Err(
            "usage: fos-refine <hand-worked|funded-guests-grace|cancel-severity [seeds]|objects-v1 [seeds] [page_size]|seed-records <seeds> <page_size>|nuc13 ...>"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os() {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("{{\"status\":\"failed\",\"error\":\"arguments must be valid UTF-8\"}}");
                return ExitCode::FAILURE;
            }
        }
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) if msg == "__DID_NOT_RUN__" => ExitCode::from(2),
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
