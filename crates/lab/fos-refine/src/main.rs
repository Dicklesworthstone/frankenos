//! Runnable CLI harness for `fos-refine` (`NUC.01/02` differential + `LAB.04` kernel oracles).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use fos_refine::{
    OBJECTS_V1_SEEDS, minimal_objects_v1_divergence, run_funded_guests_grace_differential,
    run_hand_worked_and_seeded_faults, run_objects_v1_differential,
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
                        "{{\"check\":\"objects-v1-diff\",\"status\":\"passed\",\"page_size\":{page_size},\"seeds\":{},\"total_steps\":{},\"commits\":{},\"aborts\":{},\"home_first_revoked\":{},\"receiver_first_stale\":{},\"divergences\":0,\"oracle_faults\":0}}",
                        stats.seeds,
                        stats.total_steps,
                        stats.commits,
                        stats.aborts,
                        stats.home_first_revoked,
                        stats.receiver_first_stale
                    );
                })
                .map_err(|d| {
                    // Replay the shrunk input that still diverges (`fos-93u`).
                    let minimal = minimal_objects_v1_divergence(d.seed, page_size)
                        .map(|(ops, m)| format!("{} ops {ops:?} first differing at step {} op={:?}", ops.len(), m.step, m.op));
                    format!(
                        "divergence at seed={} step={} op={:?}: {}; minimal replay: {}",
                        d.seed,
                        d.step,
                        d.op,
                        d.detail,
                        minimal.unwrap_or_else(|| "did not reproduce".into())
                    )
                })
        }
        _ => Err(
            "usage: fos-refine <hand-worked|funded-guests-grace|objects-v1 [seeds] [page_size]>"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    match run(&env::args().collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
