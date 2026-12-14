//! Runnable CLI harness for `fos-refine` (`NUC.01/02` differential + `LAB.04` kernel oracles).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use fos_refine::{
    OBJECTS_V1_SEEDS, run_funded_guests_grace_differential, run_hand_worked_and_seeded_faults,
    run_objects_v1_differential,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res: Result<(), String> = match args.get(1).map(String::as_str) {
        Some("hand-worked") => run_hand_worked_and_seeded_faults().map(|()| {
            println!(
                "{{\"check\":\"hand-worked-diff\",\"status\":\"passed\",\"page_sizes\":[4096,16384],\"empty_rights_intersection_verified\":true,\"seeded_faults_caught\":[\"RefusalMutated\",\"Rights\",\"Settlement\",\"Budget\",\"Quiescence\",\"Ownership\",\"Authority\"]}}"
            );
        }),
        Some("funded-guests-grace") => run_funded_guests_grace_differential().map(|()| {
            println!(
                "{{\"check\":\"funded-guests-grace-diff\",\"status\":\"passed\",\"oracle_obligation_leaked_verified\":true}}"
            );
        }),
        Some("objects-v1") => {
            let seeds = args
                .get(2)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(OBJECTS_V1_SEEDS);
            let page_size = args
                .get(3)
                .and_then(|s| s.parse::<u32>().ok())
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
                .map_err(|d| format!("divergence at seed={} step={} op={:?}: {}", d.seed, d.step, d.op, d.detail))
        }
        _ => Err(
            "usage: fos-refine <hand-worked|funded-guests-grace|objects-v1 [seeds] [page_size]>"
                .into(),
        ),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
