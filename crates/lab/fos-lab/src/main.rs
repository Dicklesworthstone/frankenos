#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use fos_lab::crashpack::{
    CrashpackEmbedding, CrashpackSpec, RaceOracleVerdict, build_padded_three_step_race,
    discover_three_step_race_witness, evaluate_schedule, reduce_executable_replay,
    replay_crashpack, seeded_boot_order_capture, serialize_schedule, shrink_crashpack,
    unmodeled_smp_capture, write_crashpack,
};
use fos_lab::qemu_capture::{
    CaptureVerifyPolicy, ClearanceTier, GuestBootVerdict, verify_qemu_capture_dir,
    verify_qemu_minimization,
};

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

fn run_lab05_cmd(tree: &str, args: &[String]) -> Option<ExitCode> {
    let (cmd, rest) = args.split_first()?;
    match cmd.as_str() {
        "discover-race" => {
            if !rest.is_empty() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{}`", rest[0]))
                );
                return Some(ExitCode::from(2));
            }
            match discover_three_step_race_witness() {
                Ok(witness) => {
                    let w: Vec<String> = witness.iter().map(ToString::to_string).collect();
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"witness\":[{}],\"preemption_bound\":1}}",
                        w.join(",")
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"error\":{}}}",
                        jesc(&e)
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "crashpack-emit" => {
            let Some(dir_str) = rest.first() else {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"crashpack-emit requires <dir>\"}}"
                );
                return Some(ExitCode::from(2));
            };
            let mut padding: usize = 10_000;
            let mut seen_padding = false;
            let mut native = false;
            let mut i = 1;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--padding" if i + 1 < rest.len() => {
                        if seen_padding {
                            println!(
                                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --padding\"}}"
                            );
                            return Some(ExitCode::from(2));
                        }
                        seen_padding = true;
                        const MAX_CRASHPACK_PADDING: usize = 1_000_000;
                        let Ok(n) = rest[i + 1].parse::<usize>() else {
                            println!(
                                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"invalid --padding\"}}"
                            );
                            return Some(ExitCode::from(2));
                        };
                        if n > MAX_CRASHPACK_PADDING {
                            println!(
                                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--padding exceeds maximum 1000000\"}}"
                            );
                            return Some(ExitCode::from(2));
                        }
                        padding = n;
                        i += 2;
                    }
                    "--native" | "--native-fixture" => {
                        native = true;
                        i += 1;
                    }
                    other => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("unknown arg `{other}`"))
                        );
                        return Some(ExitCode::from(2));
                    }
                }
            }
            let events = build_padded_three_step_race(padding);
            let verdict = evaluate_schedule(&events);
            let RaceOracleVerdict::Failed {
                oracle, transition, ..
            } = verdict
            else {
                println!(
                    "{{\"status\":\"failed\",\"code\":\"NO_FAILURE\",\"message\":\"reference race did not fail\"}}"
                );
                return Some(ExitCode::from(1));
            };
            let sched_text = serialize_schedule(&events);
            let trace = if native {
                "fixture_kind=simulated_non_replayable_trace_ring simulated_state=r0=0x10\n"
                    .to_string()
            } else {
                format!(
                    "simulated_steps={} oracle={oracle} transition={transition}\n",
                    events.len()
                )
            };
            // Never grant Native provenance on a CLI flag or generated bytes (fos-bh532).
            let embedding = if native {
                CrashpackEmbedding::SimulatedNegativeFixture
            } else {
                CrashpackEmbedding::Simulated
            };
            match write_crashpack(
                Path::new(dir_str),
                &CrashpackSpec {
                    embedding,
                    build_id: tree,
                    seed: 0x004C_4142_0501,
                    oracle_fired: oracle,
                    first_bad_transition: transition,
                    config: "lab05_profile=double_fetch_v1\n",
                    schedule_text: &sched_text,
                    fault_plan: "fault=hostile_header_mutation:new_len=32\n",
                    trace: &trace,
                },
            ) {
                Ok(m) => {
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":{},\"provenance_source\":{},\"qualifies_native_provenance\":false,\"schedule_len\":{},\"replayable\":{},\"schedule_sha256\":{},\"fault_plan_sha256\":{},\"oracle_fired\":{},\"first_bad_transition\":{}}}",
                        jesc(m.embedding.as_str()),
                        jesc(if native {
                            "generated_non_replayable_fixture"
                        } else {
                            "simulated_schedule"
                        }),
                        events.len(),
                        m.replayable,
                        jesc(&m.schedule_sha256),
                        jesc(&m.fault_plan_sha256),
                        jesc(&m.oracle_fired),
                        jesc(&m.first_bad_transition),
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"failed\",\"code\":{},\"detail\":{}}}",
                        jesc(e.code()),
                        jesc(&e.detail()),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "replay-crashpack" => {
            if rest.len() != 1 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"replay-crashpack requires <dir>\"}}"
                );
                return Some(ExitCode::from(2));
            }
            let dir_str = &rest[0];
            if !Path::new(dir_str).is_dir() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":\"crashpack directory not found\"}}"
                );
                return Some(ExitCode::from(2));
            }
            match replay_crashpack(Path::new(dir_str)) {
                Ok(res) => {
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"manifest_sha256\":{},\"schedule_len\":{},\"executed_steps\":{},\"oracle\":{},\"transition\":{},\"first_bad_step\":{}}}",
                        jesc(&res.manifest_sha256),
                        res.schedule_len,
                        res.executed_steps,
                        jesc(res.oracle),
                        jesc(res.transition),
                        res.first_bad_step,
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"faulted\",\"evidence_class\":\"Simulated\",\"executed_steps\":0,\"code\":{},\"detail\":{}}}",
                        jesc(e.code()),
                        jesc(&e.detail()),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "shrink-crashpack" => {
            if rest.len() != 2 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"shrink-crashpack requires <in-dir> <out-dir>\"}}"
                );
                return Some(ExitCode::from(2));
            }
            if !Path::new(&rest[0]).is_dir() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":\"input crashpack not found\"}}"
                );
                return Some(ExitCode::from(2));
            }
            match shrink_crashpack(Path::new(&rest[0]), Path::new(&rest[1])) {
                Ok(s) => {
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"original_len\":{},\"minimized_len\":{},\"oracle_evaluations\":{},\"oracle\":{},\"transition\":{}}}",
                        s.original_len,
                        s.minimized_len,
                        s.oracle_evaluations,
                        jesc(s.oracle),
                        jesc(s.transition),
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"faulted\",\"evidence_class\":\"Simulated\",\"executed_steps\":0,\"code\":{},\"detail\":{}}}",
                        jesc(e.code()),
                        jesc(&e.detail()),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "reduce-exec-replay" => {
            let Some(arch) = rest.first() else {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"reduce-exec-replay requires <x86_64|aarch64>\"}}"
                );
                return Some(ExitCode::from(2));
            };
            if arch.as_str() != "x86_64" && arch.as_str() != "aarch64" {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!(
                        "unsupported arch `{arch}` (expected x86_64 or aarch64)"
                    ))
                );
                return Some(ExitCode::from(2));
            }
            let mut smp_gap = false;
            let mut decoy = false;
            for flag in &rest[1..] {
                match flag.as_str() {
                    "--smp-gap" => smp_gap = true,
                    "--decoy" => decoy = true,
                    other => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("unknown arg `{other}`"))
                        );
                        return Some(ExitCode::from(2));
                    }
                }
            }
            let capture = if smp_gap {
                unmodeled_smp_capture(arch)
            } else {
                seeded_boot_order_capture(arch, decoy)
            };
            match reduce_executable_replay(&capture) {
                Ok(rep) => {
                    let gap = match &rep.replay_gap {
                        Some(g) => jesc(g),
                        None => "null".to_string(),
                    };
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"capture_source\":\"SimulatedFixture\",\"qualifies_native_executable_replay\":false,\"arch\":{},\"original_capture_sha256\":{},\"original_len\":{},\"minimized_len\":{},\"reproduced_twice\":{},\"checkpoint_reproduced\":{},\"violated_transition\":{},\"rejected_unrelated_same_exit_code\":{},\"oracle_version\":{},\"oracle_coverage_limit\":{},\"lab_regression_extracted\":{},\"replay_gap\":{}}}",
                        jesc(&rep.arch),
                        jesc(&rep.original_capture_sha256),
                        rep.original_len,
                        rep.minimized_len,
                        rep.reproduced_twice,
                        rep.checkpoint_reproduced,
                        jesc(&rep.violated_transition),
                        rep.rejected_unrelated_same_exit_code,
                        jesc(&rep.oracle_version),
                        jesc(&rep.oracle_coverage_limit),
                        rep.lab_regression_extracted,
                        gap,
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"faulted\",\"evidence_class\":\"Simulated\",\"error\":{}}}",
                        jesc(&e),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "verify-qemu-capture" => {
            let Some(dir_str) = rest.first() else {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"verify-qemu-capture requires <dir>\"}}"
                );
                return Some(ExitCode::from(2));
            };
            if !Path::new(dir_str).is_dir() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":\"capture directory not found\"}}"
                );
                return Some(ExitCode::from(2));
            }
            let Ok(policy) = parse_capture_policy(&rest[1..]) else {
                return Some(ExitCode::from(2));
            };
            match verify_qemu_capture_dir(Path::new(dir_str), &policy) {
                Ok(v) => {
                    let (verdict_str, violated, first_line, first_idx) = match &v.cold_verdict {
                        GuestBootVerdict::Passed { .. } => {
                            ("passed", "null".to_string(), "null".to_string(), 0usize)
                        }
                        GuestBootVerdict::Failed {
                            violated_transition,
                            first_bad_line,
                            first_bad_event_index,
                            ..
                        } => (
                            "failed_observed",
                            jesc(violated_transition),
                            first_bad_line.map_or_else(|| "null".to_string(), |l| l.to_string()),
                            *first_bad_event_index,
                        ),
                    };
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":{},\"arch\":{},\"candidate_tree\":{},\"run_id\":{},\"attempt_id\":{},\"manifest_sha256\":{},\"inputs_count\":{},\"inputs_head_sha256\":{},\"checkpoint_tag\":{},\"checkpoint_icount\":{},\"checkpoint_stage\":{},\"oracle_version\":{},\"oracle_coverage_limit\":{},\"guest_verdict\":{},\"violated_transition\":{},\"first_bad_line\":{},\"first_bad_event_index\":{},\"reproduced_twice\":{},\"checkpoint_reproduced\":{},\"replay_gap\":{}}}",
                        jesc(&v.manifest.evidence_class),
                        jesc(&v.manifest.arch),
                        jesc(&v.manifest.candidate_tree),
                        jesc(&v.manifest.run_id),
                        jesc(&v.manifest.attempt_id),
                        jesc(&v.manifest_sha256),
                        v.inputs.len(),
                        jesc(&v.inputs_head_sha256),
                        jesc(&v.manifest.checkpoint_tag),
                        v.manifest.checkpoint_icount,
                        jesc(&v.manifest.checkpoint_stage),
                        jesc(&v.manifest.oracle_version),
                        jesc(&v.manifest.oracle_coverage_limit),
                        jesc(verdict_str),
                        violated,
                        first_line,
                        first_idx,
                        v.replay_reproduced_twice,
                        v.checkpoint_reproduced,
                        if v.manifest.replay_gap == "none" {
                            "null".to_string()
                        } else {
                            jesc(&v.manifest.replay_gap)
                        },
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"faulted\",\"evidence_class\":\"NativeQemuTcg\",\"code\":{},\"detail\":{}}}",
                        jesc(e.code()),
                        jesc(&e.detail()),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        "verify-qemu-minimization" => {
            if rest.len() < 2 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"verify-qemu-minimization requires <orig-dir> <min-dir>\"}}"
                );
                return Some(ExitCode::from(2));
            }
            if !Path::new(&rest[0]).is_dir() || !Path::new(&rest[1]).is_dir() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":\"capture directory not found\"}}"
                );
                return Some(ExitCode::from(2));
            }
            let Ok(policy) = parse_capture_policy(&rest[2..]) else {
                return Some(ExitCode::from(2));
            };
            match verify_qemu_minimization(Path::new(&rest[0]), Path::new(&rest[1]), &policy) {
                Ok(rep) => {
                    let gap = rep
                        .replay_gap
                        .as_deref()
                        .map_or_else(|| "null".to_string(), jesc);
                    println!(
                        "{{\"status\":\"passed\",\"evidence_class\":\"NativeQemuTcg\",\"arch\":{},\"candidate_tree\":{},\"oracle_version\":{},\"original_manifest_sha256\":{},\"minimized_manifest_sha256\":{},\"original_input_count\":{},\"minimized_input_count\":{},\"violated_transition\":{},\"checkpoint_icount\":{},\"checkpoint_stage\":{},\"reproduced_twice\":{},\"checkpoint_reproduced\":{},\"simulated_regression_extracted\":{},\"replay_gap\":{}}}",
                        jesc(&rep.arch),
                        jesc(&rep.candidate_tree),
                        jesc(&rep.oracle_version),
                        jesc(&rep.original_manifest_sha256),
                        jesc(&rep.minimized_manifest_sha256),
                        rep.original_input_count,
                        rep.minimized_input_count,
                        jesc(&rep.violated_transition),
                        rep.checkpoint_icount,
                        jesc(&rep.checkpoint_stage),
                        rep.reproduced_twice,
                        rep.checkpoint_reproduced,
                        rep.simulated_regression_extracted,
                        gap,
                    );
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!(
                        "{{\"status\":\"faulted\",\"evidence_class\":\"NativeQemuTcg\",\"code\":{},\"detail\":{}}}",
                        jesc(e.code()),
                        jesc(&e.detail()),
                    );
                    Some(ExitCode::from(1))
                }
            }
        }
        _ => None,
    }
}

fn parse_capture_policy(args: &[String]) -> Result<CaptureVerifyPolicy, ()> {
    let mut policy = CaptureVerifyPolicy::default();
    let mut seen_clearance = false;
    let mut seen_oracle_version = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--clearance" if i + 1 < args.len() => {
                if seen_clearance {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --clearance\"}}"
                    );
                    return Err(());
                }
                seen_clearance = true;
                let Ok(tier) = ClearanceTier::parse(&args[i + 1]) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"invalid --clearance\"}}"
                    );
                    return Err(());
                };
                policy.caller_clearance = tier;
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                if policy.expected_arch.is_some() {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --arch\"}}"
                    );
                    return Err(());
                }
                policy.expected_arch = Some(args[i + 1].clone());
                i += 2;
            }
            "--tree" if i + 1 < args.len() => {
                if policy.expected_tree.is_some() {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --tree\"}}"
                    );
                    return Err(());
                }
                policy.expected_tree = Some(args[i + 1].clone());
                i += 2;
            }
            "--firmware-sha256" if i + 1 < args.len() => {
                if policy.expected_firmware_sha256.is_some() {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --firmware-sha256\"}}"
                    );
                    return Err(());
                }
                policy.expected_firmware_sha256 = Some(args[i + 1].clone());
                i += 2;
            }
            "--guest-sha256" if i + 1 < args.len() => {
                if policy.expected_guest_binary_sha256.is_some() {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --guest-sha256\"}}"
                    );
                    return Err(());
                }
                policy.expected_guest_binary_sha256 = Some(args[i + 1].clone());
                i += 2;
            }
            "--oracle-version" if i + 1 < args.len() => {
                if seen_oracle_version {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --oracle-version\"}}"
                    );
                    return Err(());
                }
                seen_oracle_version = true;
                policy.expected_oracle_version = args[i + 1].clone();
                i += 2;
            }
            "--allow-pass" => {
                policy.require_failing = false;
                i += 1;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{other}`"))
                );
                return Err(());
            }
        }
    }
    Ok(policy)
}

fn main() -> ExitCode {
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let Some(tree) = tree.to_str() else {
        eprintln!("invalid FOS_SOURCE_TREE encoding");
        return ExitCode::from(2);
    };
    let raw_args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [cmd, flag, holds] = raw_args.as_slice()
        && cmd == "nmi-abandon"
    {
        return match fos_lab::cpu::abandon::child(flag, holds) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                // The child's protocol has one refusal line. It is the one that
                // `spark-replay` gives by returning this error from `main`.
                eprintln!("Error: {e:?}");
                ExitCode::from(1)
            }
        };
    }
    let str_args: Option<Vec<String>> = raw_args
        .iter()
        .map(|a| a.to_str().map(str::to_string))
        .collect();
    if let Some(ref sargs) = str_args {
        if let Some(code) = run_lab05_cmd(tree, sargs) {
            return code;
        }
    } else if raw_args.first().and_then(|a| a.to_str()).is_some_and(|c| {
        matches!(
            c,
            "discover-race"
                | "crashpack-emit"
                | "replay-crashpack"
                | "shrink-crashpack"
                | "reduce-exec-replay"
                | "verify-qemu-capture"
                | "verify-qemu-minimization"
        )
    }) {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"non-UTF-8 command-line argument\"}}"
        );
        return ExitCode::from(2);
    }

    let trace = match raw_args.as_slice() {
        [] => fos_lab::campaign(tree),
        [cmd] if cmd == "cpu" => fos_lab::cpu::campaign(tree),
        [cmd] if cmd == "pct" => fos_lab::cpu::chooser::campaign(tree),
        [cmd] if cmd == "nmi" => fos_lab::cpu::abandon::campaign(tree),
        [cmd] if cmd == "mmu" => fos_lab::cpu::mmu::campaign(tree),
        [cmd] if cmd == "copy" => fos_lab::cpu::dpor::campaign(tree),
        [cmd] if cmd == "unified" => fos_lab::cpu::scheduler::campaign(tree),
        [cmd] if cmd == "budgets" => fos_lab::budget_campaign(tree),
        [cmd, flag] if cmd == "budgets" && flag == "--leak" => fos_lab::budget_leak(tree),
        [cmd] if cmd == "objects" => fos_lab::objects::campaign(tree, None),
        [cmd, seed] if cmd == "objects" => {
            let Some(seed) = seed.to_str().and_then(|s| s.parse().ok()) else {
                eprintln!("expected a u64 seed");
                return ExitCode::from(1);
            };
            fos_lab::objects::campaign(tree, Some(seed))
        }
        _ => {
            eprintln!(
                "usage: fos-lab [cpu | pct | nmi | mmu | copy | unified | budgets [--leak] | objects [SEED] | nmi-abandon MODE HOLDS | discover-race | crashpack-emit DIR | replay-crashpack DIR | shrink-crashpack IN OUT | reduce-exec-replay ARCH]"
            );
            return ExitCode::from(1);
        }
    };
    match trace {
        Ok(evidence) => match io::stdout().lock().write_all(evidence.value().as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
