//! `fos-simdev` CLI entrypoint (`LAB.03` G0: `fos-e26jf`, `fos-8x4`, `fos-f7f`, `fos-beg`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_simdev::devices_g1::{
    NetScenarioPlan, NetScenarioReport, StorageScenarioPlan, StorageScenarioReport,
    run_net_scenario, run_storage_scenario,
};
use fos_simdev::faults::{
    CompletionSide, FAULT_RESPONSE_TABLE, FaultClass, FaultPlan, FaultRule, execute_boot_plan,
};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn jesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_report(rep: &fos_simdev::faults::BootTraceReport) {
    let evs: Vec<String> = rep.events.iter().map(|e| jesc(e)).collect();
    let miss: Vec<String> = rep
        .missing_completions
        .iter()
        .map(ToString::to_string)
        .collect();
    let ef = match &rep.earliest_fault {
        Some(f) => jesc(f),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"plan_sha256\":{},\"trace_sha256\":{},\"earliest_fault\":{},\"missing_completions\":[{}],\"event_count\":{},\"events\":[{}]}}",
        jesc(rep.status),
        jesc(&rep.plan_sha256),
        jesc(&rep.trace_sha256),
        ef,
        miss.join(","),
        rep.events.len(),
        evs.join(","),
    );
}

fn clean_boot_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: Vec::new(),
    }
}

fn entropy_exhaust_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        // Only 8 bytes supplied while scheduled IRQ 0x30 requests 16 bytes -> EntropyExhausted.
        entropy_hex: "0011223344556677".to_string(),
        deadline_tick: 20,
        rules: Vec::new(),
    }
}

fn drop_boot_response_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::LostCompletion,
            side: CompletionSide::PreCompletion,
            delay_ticks: 0,
        }],
    }
}

fn post_completion_torn_write_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::TornWrite,
            side: CompletionSide::PostCompletion,
            delay_ticks: 0,
        }],
    }
}

fn parse_save_plan_flag(args: &[String]) -> Result<Option<PathBuf>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() == 2 && args[0] == "--save-plan" {
        return Ok(Some(PathBuf::from(&args[1])));
    }
    Err(format!("unexpected arguments: {args:?}"))
}

fn cmd_run_plan(plan: &FaultPlan, save_path: Option<PathBuf>) -> ExitCode {
    if let Some(dest) = save_path
        && let Err(e) = fs::write(&dest, plan.to_canonical_text().as_bytes())
    {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
            jesc(&format!(
                "failed to save fault plan {}: {e}",
                dest.display()
            ))
        );
        return ExitCode::from(2);
    }
    match execute_boot_plan(plan) {
        Ok(rep) => {
            print_report(&rep);
            if rep.status == "passed" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"PLAN_ERROR\",\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_replay_plan(args: &[String]) -> ExitCode {
    let Some(path) = args.first().map(PathBuf::from) else {
        eprintln!("usage: fos-simdev replay-fault-plan <plan.txt>");
        return ExitCode::from(2);
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                jesc(&format!("failed to read {}: {e}", path.display()))
            );
            return ExitCode::from(2);
        }
    };
    let plan = match FaultPlan::from_canonical_text(&text) {
        Ok(p) => p,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_PLAN\",\"message\":{}}}",
                jesc(&e)
            );
            return ExitCode::from(2);
        }
    };
    cmd_run_plan(&plan, None)
}

fn cmd_fault_table() -> ExitCode {
    let rows: Vec<String> = FAULT_RESPONSE_TABLE
        .iter()
        .map(|r| {
            format!(
                "{{\"class\":{},\"side\":{},\"typed_error\":{},\"earliest_visible_response\":{}}}",
                jesc(r.class.as_str()),
                jesc(r.side.as_str()),
                jesc(r.typed_error),
                jesc(r.earliest_visible_response),
            )
        })
        .collect();
    let pre = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PreCompletion)
        .count();
    let post = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PostCompletion)
        .count();
    println!(
        "{{\"status\":\"passed\",\"row_count\":{},\"pre_completion\":{},\"post_completion\":{},\"rows\":[{}]}}",
        FAULT_RESPONSE_TABLE.len(),
        pre,
        post,
        rows.join(",")
    );
    ExitCode::SUCCESS
}

fn join_usize(xs: &[usize]) -> String {
    xs.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn join_u64(xs: &[u64]) -> String {
    xs.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn print_storage_report(rep: &StorageScenarioReport) {
    let evs: Vec<String> = rep.events.iter().map(|e| jesc(e)).collect();
    let fm = match &rep.first_mismatch {
        Some(m) => jesc(m),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"plan_sha256\":{},\"trace_sha256\":{},\"recovered_sha256\":{},\"expected_durable_sha256\":{},\"committed_epoch\":{},\"device_disappeared\":{},\"torn_lbas\":[{}],\"raw_corrupted_lbas\":[{}],\"dropped_write_completions\":[{}],\"dropped_flush_epochs\":[{}],\"oracle_match\":{},\"first_mismatch\":{},\"event_count\":{},\"events\":[{}]}}",
        jesc(rep.status),
        jesc(&rep.plan_sha256),
        jesc(&rep.trace_sha256),
        jesc(&rep.recovered_sha256),
        jesc(&rep.expected_durable_sha256),
        rep.committed_epoch,
        rep.device_disappeared,
        join_usize(&rep.torn_lbas),
        join_usize(&rep.raw_corrupted_lbas),
        join_u64(&rep.dropped_write_completions),
        join_u64(&rep.dropped_flush_epochs),
        rep.oracle_match,
        fm,
        rep.events.len(),
        evs.join(","),
    );
}

fn print_net_report(rep: &NetScenarioReport) {
    let obs: Vec<String> = rep
        .observations
        .iter()
        .map(|o| {
            format!(
                "{{\"delivery_order\":{},\"seq\":{},\"deliver_tick\":{},\"irq_tick\":{},\"accepted\":{},\"payload_crc\":{}}}",
                o.delivery_order, o.seq, o.deliver_tick, o.irq_tick, o.accepted, o.payload_crc
            )
        })
        .collect();
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"plan_sha256\":{},\"observations_sha256\":{},\"delivery_order_seqs\":[{}],\"flap_refused_seqs\":[{}],\"wire_reordered\":{},\"irq_delay_shifted_order\":{},\"observation_count\":{},\"observations\":[{}]}}",
        jesc(rep.status),
        jesc(&rep.plan_sha256),
        jesc(&rep.observations_sha256),
        join_u64(&rep.delivery_order_seqs),
        join_u64(&rep.flap_refused_seqs),
        rep.wire_reordered,
        rep.irq_delay_shifted_order,
        rep.observations.len(),
        obs.join(","),
    );
}

fn cmd_storage_plan(plan: &StorageScenarioPlan, save_path: Option<PathBuf>) -> ExitCode {
    if let Some(dest) = save_path
        && let Err(e) = fs::write(&dest, plan.to_canonical_text().as_bytes())
    {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
            jesc(&format!(
                "failed to save storage plan {}: {e}",
                dest.display()
            ))
        );
        return ExitCode::from(2);
    }
    match run_storage_scenario(plan) {
        Ok(rep) => {
            print_storage_report(&rep);
            if rep.status == "passed" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"PLAN_ERROR\",\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_net_plan(plan: &NetScenarioPlan, save_path: Option<PathBuf>) -> ExitCode {
    if let Some(dest) = save_path
        && let Err(e) = fs::write(&dest, plan.to_canonical_text().as_bytes())
    {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
            jesc(&format!("failed to save net plan {}: {e}", dest.display()))
        );
        return ExitCode::from(2);
    }
    match run_net_scenario(plan) {
        Ok(rep) => {
            print_net_report(&rep);
            if rep.status == "passed" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"PLAN_ERROR\",\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"non-UTF-8 command-line argument\"}}"
                );
                return ExitCode::from(2);
            }
        }
    }
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: fos-simdev <boot-clean|entropy-exhaust|drop-boot-response|post-completion-fault|replay-fault-plan|fault-table> ..."
        );
        return ExitCode::from(2);
    };

    match cmd.as_str() {
        "boot-clean" | "entropy-exhaust" | "drop-boot-response" | "post-completion-fault" => {
            let save_path = match parse_save_plan_flag(rest) {
                Ok(p) => p,
                Err(msg) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                        jesc(&msg)
                    );
                    return ExitCode::from(2);
                }
            };
            let plan = match cmd.as_str() {
                "boot-clean" => clean_boot_plan(),
                "entropy-exhaust" => entropy_exhaust_plan(),
                "drop-boot-response" => drop_boot_response_plan(),
                _ => post_completion_torn_write_plan(),
            };
            cmd_run_plan(&plan, save_path)
        }
        "replay-fault-plan" => {
            if rest.len() != 1 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"replay-fault-plan takes exactly one <plan.txt> path\"}}"
                );
                return ExitCode::from(2);
            }
            cmd_replay_plan(rest)
        }
        "fault-table" => {
            if !rest.is_empty() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"fault-table accepts no extra arguments\"}}"
                );
                return ExitCode::from(2);
            }
            cmd_fault_table()
        }
        "storage-fault-replay" => {
            let mut plan = StorageScenarioPlan::default_g1();
            let mut save_path: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--save-plan" => {
                        if i + 1 >= rest.len() {
                            println!(
                                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--save-plan requires a path\"}}"
                            );
                            return ExitCode::from(2);
                        }
                        save_path = Some(PathBuf::from(&rest[i + 1]));
                        i += 2;
                    }
                    "--seed-bad-recovery" => {
                        plan.seed_bad_recovery = true;
                        i += 1;
                    }
                    "--disappear" => {
                        plan.disappear_after_writes = Some(1);
                        i += 1;
                    }
                    other => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("unknown flag `{other}`"))
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            cmd_storage_plan(&plan, save_path)
        }
        "replay-storage-plan" => {
            if rest.len() != 1 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"replay-storage-plan takes exactly one <plan.txt> path\"}}"
                );
                return ExitCode::from(2);
            }
            let path = PathBuf::from(&rest[0]);
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                        jesc(&format!("failed to read {}: {e}", path.display()))
                    );
                    return ExitCode::from(2);
                }
            };
            match StorageScenarioPlan::from_canonical_text(&text) {
                Ok(plan) => cmd_storage_plan(&plan, None),
                Err(e) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_PLAN\",\"message\":{}}}",
                        jesc(&e)
                    );
                    ExitCode::from(2)
                }
            }
        }
        "net-fault-replay" => {
            let mut plan = NetScenarioPlan::default_g1();
            let mut save_path: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--save-plan" => {
                        if i + 1 >= rest.len() {
                            println!(
                                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--save-plan requires a path\"}}"
                            );
                            return ExitCode::from(2);
                        }
                        save_path = Some(PathBuf::from(&rest[i + 1]));
                        i += 2;
                    }
                    "--perturb-swap" => {
                        plan.perturb_swap = true;
                        i += 1;
                    }
                    other => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("unknown flag `{other}`"))
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            cmd_net_plan(&plan, save_path)
        }
        "replay-net-plan" => {
            if rest.len() != 1 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"replay-net-plan takes exactly one <plan.txt> path\"}}"
                );
                return ExitCode::from(2);
            }
            let path = PathBuf::from(&rest[0]);
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                        jesc(&format!("failed to read {}: {e}", path.display()))
                    );
                    return ExitCode::from(2);
                }
            };
            match NetScenarioPlan::from_canonical_text(&text) {
                Ok(plan) => cmd_net_plan(&plan, None),
                Err(e) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_PLAN\",\"message\":{}}}",
                        jesc(&e)
                    );
                    ExitCode::from(2)
                }
            }
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
