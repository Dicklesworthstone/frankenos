//! `fos-fuzz` CLI entrypoint (`LAB.09` G0: `fos-4xmfd`, `fos-4rf`, `fos-2ii`, `fos-6f8`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_fuzz::boot_info::{
    BOOT_INFO_BRANCH_TOTAL, BootInfoCoverage, parse_boot_info, seeded_overflowing_extent_bytes,
    valid_boot_info,
};
use fos_fuzz::frm04::{
    DEFAULT_EXHAUSTIVE_DEPTH, DEFAULT_OPS_PER_SEED, DEFAULT_SEEDS, run_exhaustive_small_case,
    run_lab_multicpu_campaign, run_seeded_fault_controls,
};
use fos_fuzz::g1_abi::{
    G1_BRANCH_TOTAL, G1TargetKind, TargetCoverage, frozen_g1_corpus, minimize_g1_failure,
    parse_and_dispatch_ipc, parse_and_publish_net, parse_and_publish_storage, route_g1_target,
    run_g1_campaign, run_g1_self_test, seeded_ipc_mutated_handle_count_hi,
    seeded_ipc_mutated_handle_count_lo, seeded_net_truncated_final_field,
    seeded_storage_truncated_last_extent, valid_ipc_bytes, valid_ipc_cancel_bytes, valid_net_bytes,
    valid_storage_bytes,
};
use fos_fuzz::handle_ops::{
    HANDLE_OPS_BRANCH_TOTAL, HandleOpsCoverage, parse_and_replay_handle_ops,
    seeded_stale_generation_bytes, valid_handle_ops_stream,
};
use fos_fuzz::minimize::{
    DetRng, TargetKind, classify_failure, frozen_g0_corpus, minimize_failure, route_target,
};
use fos_fuzz::nuc03_smp::{
    DEFAULT_SMP_CPU_COUNTS, DEFAULT_SMP_LAB_SEEDS, run_nuc03_smp_fault_controls,
    run_nuc03_smp_lab_campaign,
};
use fos_fuzz::nuc10::{
    DEFAULT_SORTED_LIST_SEEDS, DEFAULT_TIMER_PORTS_SEEDS, run_nuc10_negative_controls,
    run_nuc10_oom_and_exhaustion, run_nuc10_sorted_list_differential,
    run_nuc10_timer_ports_differential,
};
use fos_fuzz::sha256::sha256_hex;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

fn json_escape(s: &str) -> String {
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

fn cmd_corpus_replay(args: &[String]) -> ExitCode {
    let mut skip_target: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--omit-target" => {
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--omit-target requires a value\"}}"
                    );
                    return ExitCode::from(2);
                };
                if !matches!(val, "boot_info" | "handle_ops") {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                        json_escape(&format!("unknown --omit-target `{val}`"))
                    );
                    return ExitCode::from(2);
                }
                skip_target = Some(val);
                i += 2;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    json_escape(&format!("unknown argument `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }

    let mut boot_cov = BootInfoCoverage::default();
    let mut handle_cov = HandleOpsCoverage::default();
    let mut cases_run = 0usize;
    let mut expected_failures = 0usize;
    let mut unexpected_mismatches = Vec::new();
    let mut trace_acc = String::new();

    for (name, target, bytes, expect_valid) in frozen_g0_corpus() {
        if skip_target == Some(target.as_str()) {
            continue;
        }
        cases_run += 1;
        let routed = route_target(&bytes);
        if routed != Some(target) {
            unexpected_mismatches.push(format!("{name}: misrouted to {routed:?}"));
            continue;
        }
        match target {
            TargetKind::BootInfo => match parse_boot_info(&bytes, &mut boot_cov) {
                Ok(info) => {
                    trace_acc.push_str(&format!("{name}:ok:g={}\n", info.granule));
                    if !expect_valid {
                        unexpected_mismatches.push(format!("{name}: expected failure, passed"));
                    }
                }
                Err(fail) => {
                    trace_acc.push_str(&format!(
                        "{name}:err:{}:{}\n",
                        fail.code,
                        fail.replay_digest()
                    ));
                    if expect_valid {
                        unexpected_mismatches
                            .push(format!("{name}: unexpected error {}", fail.code));
                    } else {
                        expected_failures += 1;
                    }
                }
            },
            TargetKind::HandleOps => match parse_and_replay_handle_ops(&bytes, &mut handle_cov) {
                Ok(sum) => {
                    trace_acc.push_str(&format!("{name}:ok:ops={}\n", sum.ops_executed));
                    if !expect_valid {
                        unexpected_mismatches.push(format!("{name}: expected failure, passed"));
                    }
                }
                Err(fail) => {
                    trace_acc.push_str(&format!(
                        "{name}:err:{}:{}\n",
                        fail.code,
                        fail.replay_digest()
                    ));
                    if expect_valid {
                        unexpected_mismatches
                            .push(format!("{name}: unexpected error {}", fail.code));
                    } else {
                        expected_failures += 1;
                    }
                }
            },
        }
    }

    let mut unfuzzed = Vec::new();
    if boot_cov.inputs_run == 0 {
        unfuzzed.push("boot_info");
    }
    if handle_cov.inputs_run == 0 {
        unfuzzed.push("handle_ops");
    }

    let ok = unexpected_mismatches.is_empty() && unfuzzed.is_empty();
    let unfuzzed_json: Vec<String> = unfuzzed.iter().map(|s| json_escape(s)).collect();
    let mismatches_json: Vec<String> = unexpected_mismatches
        .iter()
        .map(|s| json_escape(s))
        .collect();
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"cases_run\":{},\"expected_failures\":{},\"trace_sha256\":{},\"coverage\":{{\"targets_total\":2,\"targets_covered\":{},\"unfuzzed_targets\":[{}],\"boot_info\":{{\"inputs\":{},\"branches_hit\":{},\"branches_total\":{}}},\"handle_ops\":{{\"inputs\":{},\"branches_hit\":{},\"branches_total\":{}}}}},\"mismatches\":[{}]}}",
        json_escape(if ok { "passed" } else { "failed" }),
        cases_run,
        expected_failures,
        json_escape(&sha256_hex(trace_acc.as_bytes())),
        2 - unfuzzed.len(),
        unfuzzed_json.join(","),
        boot_cov.inputs_run,
        boot_cov.branches_hit(),
        BOOT_INFO_BRANCH_TOTAL,
        handle_cov.inputs_run,
        handle_cov.branches_hit(),
        HANDLE_OPS_BRANCH_TOTAL,
        mismatches_json.join(","),
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_route_seed(args: &[String]) -> ExitCode {
    let Some(path) = args.first().map(PathBuf::from) else {
        eprintln!("usage: fos-fuzz route-seed <file.bin>");
        return ExitCode::from(2);
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                json_escape(&format!("failed to read {}: {e}", path.display()))
            );
            return ExitCode::from(2);
        }
    };
    let Some(target) = route_target(&bytes) else {
        println!(
            "{{\"status\":\"failed\",\"code\":\"UnknownSeedTarget\",\"input_sha256\":{}}}",
            json_escape(&sha256_hex(&bytes))
        );
        return ExitCode::from(1);
    };
    match classify_failure(target, &bytes) {
        None => {
            println!(
                "{{\"status\":\"passed\",\"target\":{},\"input_len\":{},\"input_sha256\":{}}}",
                json_escape(target.as_str()),
                bytes.len(),
                json_escape(&sha256_hex(&bytes))
            );
            ExitCode::SUCCESS
        }
        Some(cls) => {
            println!(
                "{{\"status\":\"failed\",\"target\":{},\"error_code\":{},\"replay_digest\":{},\"semantic_witness\":{},\"input_len\":{},\"input_sha256\":{},\"message\":{}}}",
                json_escape(cls.target.as_str()),
                json_escape(&cls.error_code),
                json_escape(&cls.replay_digest),
                json_escape(&cls.semantic_witness),
                bytes.len(),
                json_escape(&sha256_hex(&bytes)),
                json_escape(&cls.message)
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_minimize(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: fos-fuzz minimize <input.bin> [--out <minimized.bin>]");
        return ExitCode::from(2);
    }
    let in_path = PathBuf::from(&args[0]);
    let out_path = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| PathBuf::from(&w[1]));
    let bytes = match fs::read(&in_path) {
        Ok(b) => b,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                json_escape(&format!("failed to read {}: {e}", in_path.display()))
            );
            return ExitCode::from(2);
        }
    };
    let Some(target) = route_target(&bytes) else {
        println!("{{\"status\":\"failed\",\"code\":\"UnknownSeedTarget\"}}");
        return ExitCode::from(1);
    };
    match minimize_failure(target, &bytes) {
        Ok(res) => {
            if let Some(dest) = out_path
                && let Err(e) = fs::write(&dest, &res.minimized_bytes)
            {
                println!(
                    "{{\"status\":\"failed\",\"code\":\"WRITE_ERROR\",\"message\":{}}}",
                    json_escape(&format!("failed to write {}: {e}", dest.display()))
                );
                return ExitCode::from(1);
            }
            println!(
                "{{\"status\":\"passed\",\"target\":{},\"error_code\":{},\"replay_digest\":{},\"original_len\":{},\"minimized_len\":{},\"original_sha256\":{},\"minimized_sha256\":{}}}",
                json_escape(res.classification.target.as_str()),
                json_escape(&res.classification.error_code),
                json_escape(&res.classification.replay_digest),
                res.original_len,
                res.minimized_len,
                json_escape(&res.original_sha256),
                json_escape(&res.minimized_sha256),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{{\"status\":\"failed\",\"code\":\"MINIMIZE_ERROR\",\"message\":{}}}",
                json_escape(&e)
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_emit_fixtures(args: &[String]) -> ExitCode {
    if args.len() < 2 || args[0] != "--out" {
        eprintln!("usage: fos-fuzz emit-fixtures --out <dir>");
        return ExitCode::from(2);
    }
    let dir = PathBuf::from(&args[1]);
    if let Err(e) = fs::create_dir_all(&dir) {
        println!(
            "{{\"status\":\"failed\",\"code\":\"IO_ERROR\",\"message\":{}}}",
            json_escape(&format!("mkdir failed: {e}"))
        );
        return ExitCode::from(1);
    }
    let boot_ovf = seeded_overflowing_extent_bytes();
    let stale_gen = seeded_stale_generation_bytes();
    let mut padded_boot = boot_ovf.clone();
    padded_boot.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef].repeat(16));
    let mut padded_handle = stale_gen.clone();
    padded_handle.extend_from_slice(&[0xaa, 0x55].repeat(32));

    let items: [(&str, &[u8]); 4] = [
        ("boot_overflow.bin", &boot_ovf),
        ("handle_stale_gen.bin", &stale_gen),
        ("boot_overflow_padded.bin", &padded_boot),
        ("handle_stale_gen_padded.bin", &padded_handle),
    ];
    for (fname, data) in items {
        if let Err(e) = fs::write(dir.join(fname), data) {
            println!(
                "{{\"status\":\"failed\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                json_escape(&format!("write {fname} failed: {e}"))
            );
            return ExitCode::from(1);
        }
    }
    println!(
        "{{\"status\":\"passed\",\"written\":4,\"boot_overflow_sha256\":{},\"handle_stale_gen_sha256\":{}}}",
        json_escape(&sha256_hex(&boot_ovf)),
        json_escape(&sha256_hex(&stale_gen)),
    );
    ExitCode::SUCCESS
}

fn cmd_fuzz_campaign(args: &[String]) -> ExitCode {
    let mut seed = 0x464f_5339u64;
    let mut iterations = 128usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                let Some(raw) = args.get(i + 1) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--seed requires a u64 value\"}}"
                    );
                    return ExitCode::from(2);
                };
                match raw.parse::<u64>() {
                    Ok(v) => seed = v,
                    Err(_) => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            json_escape(&format!("invalid --seed `{raw}`"))
                        );
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--iterations" => {
                let Some(raw) = args.get(i + 1) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--iterations requires a positive integer\"}}"
                    );
                    return ExitCode::from(2);
                };
                match raw.parse::<usize>() {
                    Ok(v) if v > 0 => iterations = v,
                    _ => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            json_escape(&format!("invalid --iterations `{raw}` (must be >= 1)"))
                        );
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    json_escape(&format!("unknown argument `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }

    let mut rng = DetRng::new(seed);
    let mut boot_cov = BootInfoCoverage::default();
    let mut handle_cov = HandleOpsCoverage::default();
    let base_boot_4k = fos_fuzz::boot_info::encode_boot_info(&valid_boot_info(4096));
    let base_boot_16k = fos_fuzz::boot_info::encode_boot_info(&valid_boot_info(16384));
    let base_handle = fos_fuzz::handle_ops::encode_handle_ops(&valid_handle_ops_stream());

    let mut boot_codes: BTreeSet<&'static str> = BTreeSet::new();
    let mut handle_codes: BTreeSet<&'static str> = BTreeSet::new();
    let mut trace_acc = String::new();

    // Always seed deterministic baseline inputs first.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "baseline seed populates coverage map regardless of parse outcome"
    )]
    let _ = parse_boot_info(&base_boot_4k, &mut boot_cov);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "baseline seed populates coverage map regardless of parse outcome"
    )]
    let _ = parse_boot_info(&base_boot_16k, &mut boot_cov);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "baseline seed populates coverage map regardless of replay outcome"
    )]
    let _ = parse_and_replay_handle_ops(&base_handle, &mut handle_cov);

    for i in 0..iterations {
        let mut_b = rng.mutate_bytes(if i % 2 == 0 {
            &base_boot_4k
        } else {
            &base_boot_16k
        });
        match parse_boot_info(&mut_b, &mut boot_cov) {
            Ok(_) => trace_acc.push_str(&format!("b{i}:ok;")),
            Err(e) => {
                boot_codes.insert(e.code);
                trace_acc.push_str(&format!("b{i}:{};", e.code));
            }
        }
        let mut_h = rng.mutate_bytes(&base_handle);
        match parse_and_replay_handle_ops(&mut_h, &mut handle_cov) {
            Ok(_) => trace_acc.push_str(&format!("h{i}:ok;")),
            Err(e) => {
                handle_codes.insert(e.code);
                trace_acc.push_str(&format!("h{i}:{};", e.code));
            }
        }
    }

    println!(
        "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"seed\":{},\"iterations\":{},\"campaign_digest\":{},\"boot_info\":{{\"inputs\":{},\"branches_hit\":{},\"branches_total\":{},\"distinct_errors\":{}}},\"handle_ops\":{{\"inputs\":{},\"branches_hit\":{},\"branches_total\":{},\"distinct_errors\":{}}}}}",
        seed,
        iterations,
        json_escape(&sha256_hex(trace_acc.as_bytes())),
        boot_cov.inputs_run,
        boot_cov.branches_hit(),
        BOOT_INFO_BRANCH_TOTAL,
        boot_codes.len(),
        handle_cov.inputs_run,
        handle_cov.branches_hit(),
        HANDLE_OPS_BRANCH_TOTAL,
        handle_codes.len(),
    );
    ExitCode::SUCCESS
}

/// Use the EFI decoder itself. Expected decisions are supplied independently
/// by the FRM.01 model, never inferred from the target's previous output.
fn cmd_loader_replay(args: &[String]) -> ExitCode {
    let unavailable = || {
        println!(r#"{{"status":"unavailable","code":"LoaderCorpusUnavailable"}}"#);
        ExitCode::from(2)
    };
    let malformed = || {
        println!(r#"{{"status":"failed","code":"InvalidLoaderCorpus"}}"#);
        ExitCode::FAILURE
    };
    let [arch, path] = args else {
        return unavailable();
    };
    let arm = match arch.as_str() {
        "aarch64" => true,
        "x86_64" => false,
        _ => return unavailable(),
    };
    const MAX_RECORDS: usize = 4096;
    // Include the first extent beyond the single-sector limit.
    const MAX_LEN: usize = fos_boot::boot_info::MAX_PROBE_BYTES + 24;
    const LIMIT: usize = 10 + MAX_RECORDS * (3 + MAX_LEN);
    let Ok(file) = fs::File::open(path) else {
        return unavailable();
    };
    let mut bytes = Vec::new();
    if file.take(LIMIT as u64 + 1).read_to_end(&mut bytes).is_err() {
        return unavailable();
    }
    if bytes.len() > LIMIT || bytes.len() < 10 || !bytes.starts_with(b"FOSLAB09") {
        return malformed();
    }
    let count = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    if !(1..=MAX_RECORDS).contains(&count) {
        return malformed();
    }
    let mut rest = &bytes[10..];
    let mut trace = Vec::with_capacity(count);
    for step in 1..=count {
        let [lo, hi, expected @ 0..=1, body @ ..] = rest else {
            return malformed();
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi]));
        if len > MAX_LEN || len > body.len() {
            return malformed();
        }
        let wire = &body[..len];
        rest = &body[len..];
        let result = fos_boot::boot_info::validate_probe(wire, arm);
        let actual = u8::from(result.is_ok());
        if actual != *expected {
            let reason = result.err().unwrap_or("accepted");
            println!(
                r#"{{"status":"failed","code":"LoaderDivergence","arch":"{arch}","step":{step},"expected":{expected},"observed":{actual},"reason":"{reason}","input_sha256":"{}"}}"#,
                sha256_hex(wire)
            );
            return ExitCode::FAILURE;
        }
        trace.push(actual);
    }
    if !rest.is_empty() {
        return malformed();
    }
    let accepted = trace.iter().filter(|&&b| b == 1).count();
    println!(
        r#"{{"status":"passed","target":"fos-boot","arch":"{arch}","cases_run":{count},"accepted":{accepted},"rejected":{},"corpus_sha256":"{}","trace_sha256":"{}"}}"#,
        count - accepted,
        sha256_hex(&bytes),
        sha256_hex(&trace),
    );
    ExitCode::SUCCESS
}

fn cmd_nuc10(args: &[String]) -> ExitCode {
    let fail = |msg: &str| {
        eprintln!(r#"{{"status":"failed","error":{}}}"#, json_escape(msg));
        ExitCode::FAILURE
    };
    let Some((sub, rest)) = args.split_first() else {
        return fail(
            "usage: fos-fuzz nuc10 <sorted-list-diff [seeds]|timer-ports-diff [seeds]|oom-and-exhaustion|negative-controls>",
        );
    };
    match sub.as_str() {
        "sorted-list-diff" if rest.len() <= 1 => {
            let seeds = match rest.first() {
                Some(s) => match s.parse::<u64>() {
                    Ok(n) if n > 0 => n,
                    _ => return fail("expected positive integer seed count"),
                },
                None => DEFAULT_SORTED_LIST_SEEDS,
            };
            match run_nuc10_sorted_list_differential(seeds) {
                Ok(st) => {
                    println!(
                        r#"{{"status":"passed","unit":"fos-2d5ua","case":"nuc10-sorted-list-diff","evidence_class":"Simulated","seeds":{},"total_steps":{},"arms":{},"cancels":{},"stale_cancel_refusals":{},"region_cancels":{},"advances":{},"fired_timers":{},"wrap_boundary_fires":{},"clock_regressions_refused":{},"tickless_idle_checks":{},"divergences":0}}"#,
                        st.seeds,
                        st.total_steps,
                        st.arms,
                        st.cancels,
                        st.stale_cancel_refusals,
                        st.region_cancels,
                        st.advances,
                        st.fired_timers,
                        st.wrap_boundary_fires,
                        st.clock_regressions_refused,
                        st.tickless_idle_checks
                    );
                    ExitCode::SUCCESS
                }
                Err(d) => fail(&format!("{d:?}")),
            }
        }
        "timer-ports-diff" if rest.len() <= 1 => {
            let seeds = match rest.first() {
                Some(s) => match s.parse::<u64>() {
                    Ok(n) if n > 0 => n,
                    _ => return fail("expected positive integer seed count"),
                },
                None => DEFAULT_TIMER_PORTS_SEEDS,
            };
            match run_nuc10_timer_ports_differential(seeds) {
                Ok(st) => {
                    println!(
                        r#"{{"status":"passed","unit":"fos-2d5ua","case":"nuc10-timer-ports-diff","evidence_class":"Simulated","seeds":{},"total_steps":{},"oneshot_arms":{},"periodic_arms":{},"packets_delivered":{},"periodic_edges_delivered":{},"oneshot_once_verified":{},"region_retirements":{},"tickless_idle_checks":{},"divergences":0}}"#,
                        st.seeds,
                        st.total_steps,
                        st.oneshot_arms,
                        st.periodic_arms,
                        st.packets_delivered,
                        st.periodic_edges_delivered,
                        st.oneshot_once_verified,
                        st.region_retirements,
                        st.tickless_idle_checks
                    );
                    ExitCode::SUCCESS
                }
                Err(d) => fail(&format!("{d:?}")),
            }
        }
        "oom-and-exhaustion" if rest.is_empty() => match run_nuc10_oom_and_exhaustion() {
            Ok(st) => {
                println!(
                    r#"{{"status":"passed","unit":"fos-2d5ua","case":"nuc10-oom-and-exhaustion","evidence_class":"Simulated","oom_arm_checks":{},"oom_advance_checks":{},"oom_sched_checks":{},"boundary_checks":{},"divergences":0}}"#,
                    st.oom_arm_checks,
                    st.oom_advance_checks,
                    st.oom_sched_checks,
                    st.boundary_checks
                );
                ExitCode::SUCCESS
            }
            Err(d) => fail(&format!("{d:?}")),
        },
        "negative-controls" if rest.is_empty() => match run_nuc10_negative_controls() {
            Ok(st) => {
                println!(
                    r#"{{"status":"passed","unit":"fos-2d5ua","case":"nuc10-negative-controls","evidence_class":"Simulated","controls_passed":{},"undetected_faults":0}}"#,
                    st.controls_passed
                );
                ExitCode::SUCCESS
            }
            Err(d) => fail(&format!("{d:?}")),
        },
        _ => fail(
            "usage: fos-fuzz nuc10 <sorted-list-diff [seeds]|timer-ports-diff [seeds]|oom-and-exhaustion|negative-controls>",
        ),
    }
}

fn cmd_g1(args: &[String]) -> ExitCode {
    let bad_arg = |msg: &str| {
        println!(
            r#"{{"status":"unavailable","code":"INVALID_ARG","message":{}}}"#,
            json_escape(msg)
        );
        ExitCode::from(2)
    };
    let Some((sub, rest)) = args.split_first() else {
        return bad_arg(
            "usage: fos-fuzz g1 <corpus-replay|emit-fixtures|route-seed|minimize|fuzz-campaign|self-test> ...",
        );
    };
    match sub.as_str() {
        "corpus-replay" => {
            let mut omit: Option<G1TargetKind> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--omit-target" => {
                        let Some(val) = rest.get(i + 1).map(String::as_str) else {
                            return bad_arg("--omit-target requires a value");
                        };
                        let Some(kind) = G1TargetKind::from_str_name(val) else {
                            return bad_arg(&format!("unknown --omit-target `{val}`"));
                        };
                        omit = Some(kind);
                        i += 2;
                    }
                    other => return bad_arg(&format!("unknown argument `{other}`")),
                }
            }
            let mut ipc_cov = TargetCoverage::default();
            let mut sto_cov = TargetCoverage::default();
            let mut net_cov = TargetCoverage::default();
            let mut cases_run = 0usize;
            let mut expected_failures = 0usize;
            let mut mismatches: Vec<String> = Vec::new();
            let mut trace = String::new();
            for (name, target, bytes, expect_valid) in frozen_g1_corpus() {
                if omit == Some(target) {
                    continue;
                }
                cases_run += 1;
                if route_g1_target(&bytes) != Some(target) {
                    mismatches.push(format!("{name}: misrouted"));
                    continue;
                }
                match target {
                    G1TargetKind::IpcAbi => match parse_and_dispatch_ipc(&bytes, &mut ipc_cov) {
                        Ok(o) => {
                            trace.push_str(&format!(
                                "{name}:ok:tx={}:charge={}:cancel={}\n",
                                o.transferred_handles, o.receiver_charge_delta, o.cancelled
                            ));
                            if !expect_valid {
                                mismatches.push(format!("{name}: expected failure, passed"));
                            }
                        }
                        Err(f) => {
                            trace.push_str(&format!(
                                "{name}:err:{}:{}\n",
                                f.code,
                                f.replay_digest()
                            ));
                            if expect_valid {
                                mismatches.push(format!("{name}: unexpected error {}", f.code));
                            } else if f.transferred_handles != 0 || f.receiver_charge_delta != 0 {
                                mismatches
                                    .push(format!("{name}: non-zero transfer/charge on refusal"));
                            } else {
                                expected_failures += 1;
                            }
                        }
                    },
                    G1TargetKind::StorageExtent => {
                        match parse_and_publish_storage(&bytes, &mut sto_cov) {
                            Ok(o) => {
                                trace.push_str(&format!(
                                    "{name}:ok:ext={}:blk={}\n",
                                    o.published_extents, o.total_blocks
                                ));
                                if !expect_valid {
                                    mismatches.push(format!("{name}: expected failure, passed"));
                                }
                            }
                            Err(f) => {
                                trace.push_str(&format!(
                                    "{name}:err:{}:{}\n",
                                    f.code,
                                    f.replay_digest()
                                ));
                                if expect_valid {
                                    mismatches.push(format!("{name}: unexpected error {}", f.code));
                                } else if f.published_items != 0 {
                                    mismatches.push(format!("{name}: partial publication"));
                                } else {
                                    expected_failures += 1;
                                }
                            }
                        }
                    }
                    G1TargetKind::NetFrame => match parse_and_publish_net(&bytes, &mut net_cov) {
                        Ok(o) => {
                            trace.push_str(&format!(
                                "{name}:ok:fields={}:bytes={}\n",
                                o.published_fields, o.total_value_bytes
                            ));
                            if !expect_valid {
                                mismatches.push(format!("{name}: expected failure, passed"));
                            }
                        }
                        Err(f) => {
                            trace.push_str(&format!(
                                "{name}:err:{}:{}\n",
                                f.code,
                                f.replay_digest()
                            ));
                            if expect_valid {
                                mismatches.push(format!("{name}: unexpected error {}", f.code));
                            } else if f.published_items != 0 {
                                mismatches.push(format!("{name}: partial publication"));
                            } else {
                                expected_failures += 1;
                            }
                        }
                    },
                }
            }
            let mut unfuzzed: Vec<&str> = Vec::new();
            if ipc_cov.inputs_run == 0 {
                unfuzzed.push("ipc_abi");
            }
            if sto_cov.inputs_run == 0 {
                unfuzzed.push("storage_extent");
            }
            if net_cov.inputs_run == 0 {
                unfuzzed.push("net_frame");
            }
            let ok = mismatches.is_empty() && unfuzzed.is_empty();
            let unfuzzed_json: Vec<String> = unfuzzed.iter().map(|s| json_escape(s)).collect();
            let mis_json: Vec<String> = mismatches.iter().map(|s| json_escape(s)).collect();
            println!(
                concat!(
                    r#"{{"status":{},"evidence_class":"Simulated","cases_run":{},"expected_failures":{},"#,
                    r#""mismatches":[{}],"trace_sha256":{},"coverage":{{"targets_total":3,"targets_covered":{},"#,
                    r#""unfuzzed_targets":[{}],"#,
                    r#""ipc_abi":{{"inputs":{},"branches_hit":{},"branches_total":{}}},"#,
                    r#""storage_extent":{{"inputs":{},"branches_hit":{},"branches_total":{}}},"#,
                    r#""net_frame":{{"inputs":{},"branches_hit":{},"branches_total":{}}}}}}}"#
                ),
                json_escape(if ok { "passed" } else { "failed" }),
                cases_run,
                expected_failures,
                mis_json.join(","),
                json_escape(&sha256_hex(trace.as_bytes())),
                3 - unfuzzed.len(),
                unfuzzed_json.join(","),
                ipc_cov.inputs_run,
                ipc_cov.branches_hit(),
                G1_BRANCH_TOTAL,
                sto_cov.inputs_run,
                sto_cov.branches_hit(),
                G1_BRANCH_TOTAL,
                net_cov.inputs_run,
                net_cov.branches_hit(),
                G1_BRANCH_TOTAL,
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "emit-fixtures" => {
            if rest.len() != 2 || rest[0] != "--out" {
                return bad_arg("usage: fos-fuzz g1 emit-fixtures --out <dir>");
            }
            let dir = PathBuf::from(&rest[1]);
            if fs::create_dir_all(&dir).is_err() {
                return bad_arg("failed to create fixture output directory");
            }
            let mut bad_ipc_ver = valid_ipc_bytes();
            bad_ipc_ver[8..10].copy_from_slice(&99u16.to_le_bytes());
            let mut bad_ipc_ver_padded = bad_ipc_ver.clone();
            bad_ipc_ver_padded.extend_from_slice(&[0xaau8; 48]);

            let mut bad_sto_ver = valid_storage_bytes();
            bad_sto_ver[8..10].copy_from_slice(&99u16.to_le_bytes());
            let mut bad_sto_ver_padded = bad_sto_ver.clone();
            bad_sto_ver_padded.extend_from_slice(&[0xbbu8; 48]);

            let mut bad_net_ver = valid_net_bytes();
            bad_net_ver[8..10].copy_from_slice(&99u16.to_le_bytes());
            let mut bad_net_ver_padded = bad_net_ver.clone();
            bad_net_ver_padded.extend_from_slice(&[0xccu8; 48]);

            let files: [(&str, Vec<u8>); 10] = [
                ("ipc_valid.bin", valid_ipc_bytes()),
                ("ipc_cancel.bin", valid_ipc_cancel_bytes()),
                (
                    "ipc_mutated_count_hi.bin",
                    seeded_ipc_mutated_handle_count_hi(),
                ),
                (
                    "ipc_mutated_count_lo.bin",
                    seeded_ipc_mutated_handle_count_lo(),
                ),
                ("storage_valid.bin", valid_storage_bytes()),
                (
                    "storage_trunc_last.bin",
                    seeded_storage_truncated_last_extent(),
                ),
                ("net_valid.bin", valid_net_bytes()),
                ("net_trunc_final.bin", seeded_net_truncated_final_field()),
                ("ipc_bad_ver_padded.bin", bad_ipc_ver_padded),
                ("storage_bad_ver_padded.bin", bad_sto_ver_padded),
            ];
            let mut entries = Vec::new();
            for (fname, data) in &files {
                if fs::write(dir.join(fname), data).is_err() {
                    return bad_arg("failed writing fixture");
                }
                entries.push(format!(
                    "{}:{}",
                    json_escape(fname),
                    json_escape(&sha256_hex(data))
                ));
            }
            if fs::write(dir.join("net_bad_ver_padded.bin"), &bad_net_ver_padded).is_err() {
                return bad_arg("failed writing fixture");
            }
            entries.push(format!(
                "{}:{}",
                json_escape("net_bad_ver_padded.bin"),
                json_escape(&sha256_hex(&bad_net_ver_padded))
            ));
            println!(
                r#"{{"status":"passed","written":{},"digests":{{{}}}}}"#,
                entries.len(),
                entries.join(",")
            );
            ExitCode::SUCCESS
        }
        "route-seed" => {
            if rest.len() != 1 {
                return bad_arg("usage: fos-fuzz g1 route-seed <path>");
            }
            let Ok(bytes) = fs::read(&rest[0]) else {
                return bad_arg("failed to read seed file");
            };
            let Some(target) = route_g1_target(&bytes) else {
                println!(
                    r#"{{"status":"failed","error_code":"UnknownTargetMagic","input_len":{},"input_sha256":{}}}"#,
                    bytes.len(),
                    json_escape(&sha256_hex(&bytes))
                );
                return ExitCode::FAILURE;
            };
            let mut cov = TargetCoverage::default();
            match target {
                G1TargetKind::IpcAbi => match parse_and_dispatch_ipc(&bytes, &mut cov) {
                    Ok(o) => {
                        println!(
                            concat!(
                                r#"{{"status":"passed","target":"ipc_abi","method_id":{},"region_id":{},"#,
                                r#""declared_handles":{},"transferred_handles":{},"sender_handles_remaining":{},"#,
                                r#""receiver_charge_delta":{},"cancelled":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            o.method_id,
                            o.region_id,
                            o.declared_handles,
                            o.transferred_handles,
                            o.sender_handles_remaining,
                            o.receiver_charge_delta,
                            o.cancelled,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::SUCCESS
                    }
                    Err(f) => {
                        println!(
                            concat!(
                                r#"{{"status":"failed","target":"ipc_abi","error_code":{},"semantic_witness":{},"#,
                                r#""replay_digest":{},"transferred_handles":{},"receiver_charge_delta":{},"#,
                                r#""published_items":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            json_escape(f.code),
                            json_escape(&f.witness),
                            json_escape(&f.replay_digest()),
                            f.transferred_handles,
                            f.receiver_charge_delta,
                            f.published_items,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::FAILURE
                    }
                },
                G1TargetKind::StorageExtent => match parse_and_publish_storage(&bytes, &mut cov) {
                    Ok(o) => {
                        println!(
                            concat!(
                                r#"{{"status":"passed","target":"storage_extent","generation":{},"block_size":{},"#,
                                r#""published_extents":{},"total_blocks":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            o.generation,
                            o.block_size,
                            o.published_extents,
                            o.total_blocks,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::SUCCESS
                    }
                    Err(f) => {
                        println!(
                            concat!(
                                r#"{{"status":"failed","target":"storage_extent","error_code":{},"semantic_witness":{},"#,
                                r#""replay_digest":{},"published_items":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            json_escape(f.code),
                            json_escape(&f.witness),
                            json_escape(&f.replay_digest()),
                            f.published_items,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::FAILURE
                    }
                },
                G1TargetKind::NetFrame => match parse_and_publish_net(&bytes, &mut cov) {
                    Ok(o) => {
                        println!(
                            concat!(
                                r#"{{"status":"passed","target":"net_frame","src_port":{},"dst_port":{},"#,
                                r#""flow_id":{},"published_fields":{},"total_value_bytes":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            o.src_port,
                            o.dst_port,
                            o.flow_id,
                            o.published_fields,
                            o.total_value_bytes,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::SUCCESS
                    }
                    Err(f) => {
                        println!(
                            concat!(
                                r#"{{"status":"failed","target":"net_frame","error_code":{},"semantic_witness":{},"#,
                                r#""replay_digest":{},"published_items":{},"input_len":{},"input_sha256":{}}}"#
                            ),
                            json_escape(f.code),
                            json_escape(&f.witness),
                            json_escape(&f.replay_digest()),
                            f.published_items,
                            bytes.len(),
                            json_escape(&sha256_hex(&bytes)),
                        );
                        ExitCode::FAILURE
                    }
                },
            }
        }
        "minimize" => {
            if rest.len() != 3 || rest[1] != "--out" {
                return bad_arg("usage: fos-fuzz g1 minimize <in> --out <out>");
            }
            let Ok(bytes) = fs::read(&rest[0]) else {
                return bad_arg("failed to read input seed");
            };
            let Some((min_bytes, fail)) = minimize_g1_failure(&bytes) else {
                println!(r#"{{"status":"failed","error_code":"NotAFailingSeed"}}"#);
                return ExitCode::FAILURE;
            };
            if fs::write(&rest[2], &min_bytes).is_err() {
                return bad_arg("failed to write minimized seed");
            }
            println!(
                concat!(
                    r#"{{"status":"passed","target":{},"error_code":{},"semantic_witness":{},"#,
                    r#""replay_digest":{},"original_len":{},"original_sha256":{},"#,
                    r#""minimized_len":{},"minimized_sha256":{}}}"#
                ),
                json_escape(fail.target.as_str()),
                json_escape(fail.code),
                json_escape(&fail.witness),
                json_escape(&fail.replay_digest()),
                bytes.len(),
                json_escape(&sha256_hex(&bytes)),
                min_bytes.len(),
                json_escape(&sha256_hex(&min_bytes)),
            );
            ExitCode::SUCCESS
        }
        "fuzz-campaign" => {
            let mut seed: u64 = 20261219;
            let mut iterations: usize = 256;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--seed" => {
                        let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                            return bad_arg("--seed requires u64");
                        };
                        seed = v;
                        i += 2;
                    }
                    "--iterations" => {
                        let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                            return bad_arg("--iterations requires usize");
                        };
                        if v == 0 || v > 100_000 {
                            return bad_arg("--iterations must be in 1..=100000");
                        }
                        iterations = v;
                        i += 2;
                    }
                    other => return bad_arg(&format!("unknown argument `{other}`")),
                }
            }
            let st = run_g1_campaign(seed, iterations);
            let ok = st.zero_charge_violations == 0 && st.partial_publish_violations == 0;
            println!(
                concat!(
                    r#"{{"status":{},"evidence_class":"Simulated","seed":{},"iterations":{},"#,
                    r#""campaign_digest":{},"zero_charge_violations":{},"partial_publish_violations":{},"#,
                    r#""ipc_abi":{{"inputs":{},"branches_hit":{},"branches_total":{}}},"#,
                    r#""storage_extent":{{"inputs":{},"branches_hit":{},"branches_total":{}}},"#,
                    r#""net_frame":{{"inputs":{},"branches_hit":{},"branches_total":{}}}}}"#
                ),
                json_escape(if ok { "passed" } else { "failed" }),
                st.seed,
                st.iterations,
                json_escape(&st.campaign_digest),
                st.zero_charge_violations,
                st.partial_publish_violations,
                st.ipc_cov.inputs_run,
                st.ipc_cov.branches_hit(),
                G1_BRANCH_TOTAL,
                st.storage_cov.inputs_run,
                st.storage_cov.branches_hit(),
                G1_BRANCH_TOTAL,
                st.net_cov.inputs_run,
                st.net_cov.branches_hit(),
                G1_BRANCH_TOTAL,
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "self-test" => match run_g1_self_test() {
            Ok((unit_checks, seeded_faults_caught)) => {
                println!(
                    r#"{{"status":"passed","evidence_class":"Simulated","unit_checks":{unit_checks},"seeded_faults_caught":{seeded_faults_caught}}}"#
                );
                ExitCode::SUCCESS
            }
            Err(msg) => {
                println!(r#"{{"status":"failed","error":{}}}"#, json_escape(&msg));
                ExitCode::FAILURE
            }
        },
        other => bad_arg(&format!("unknown g1 subcommand `{other}`")),
    }
}

fn cmd_frm04(args: &[String]) -> ExitCode {
    let bad_arg = |msg: &str| {
        println!(
            r#"{{"status":"did-not-run","code":"INVALID_ARG","message":{}}}"#,
            json_escape(msg)
        );
        ExitCode::from(2)
    };
    let Some((sub, rest)) = args.split_first() else {
        return bad_arg(
            "usage: fos-fuzz frm04 <exhaustive|seeded|fault-controls|all> [--depth N] [--seeds N] [--ops N] [--cpus N]",
        );
    };
    let mut depth = DEFAULT_EXHAUSTIVE_DEPTH;
    let mut seeds = DEFAULT_SEEDS;
    let mut ops = DEFAULT_OPS_PER_SEED;
    let mut cpus = 2usize;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--depth" => {
                let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                    return bad_arg("--depth requires usize");
                };
                if v == 0 || v > 32 {
                    return bad_arg("--depth must be in 1..=32");
                }
                depth = v;
                i += 2;
            }
            "--seeds" => {
                let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                    return bad_arg("--seeds requires u64");
                };
                if v == 0 || v > 4096 {
                    return bad_arg("--seeds must be in 1..=4096");
                }
                seeds = v;
                i += 2;
            }
            "--ops" => {
                let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                    return bad_arg("--ops requires usize");
                };
                if v == 0 || v > 4096 {
                    return bad_arg("--ops must be in 1..=4096");
                }
                ops = v;
                i += 2;
            }
            "--cpus" => {
                let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                    return bad_arg("--cpus requires usize");
                };
                if !(2..=8).contains(&v) {
                    return bad_arg("--cpus must be in 2..=8");
                }
                cpus = v;
                i += 2;
            }
            other => return bad_arg(&format!("unknown argument `{other}`")),
        }
    }

    let fmt_opt = |o: &Option<String>| match o {
        Some(s) => json_escape(s),
        None => "null".to_owned(),
    };

    match sub.as_str() {
        "exhaustive" => {
            let ex = run_exhaustive_small_case(depth);
            let ok = ex.passed();
            println!(
                concat!(
                    r#"{{"status":{},"evidence_class":"Simulated","subject":"fos-frame-mm::BootFrames","#,
                    r#""frames":{},"cpus":{},"max_depth":{},"distinct_states":{},"#,
                    r#""transitions_checked":{},"max_depth_reached":{},"complete_closure":{},"#,
                    r#""drained_states_verified":{},"leaks":{},"double_frees":{},"#,
                    r#""shared_frames":{},"quarantine_reuses":{},"lock_acquires":{},"#,
                    r#""first_divergence":{}}}"#
                ),
                json_escape(if ok { "passed" } else { "failed" }),
                ex.frames,
                ex.cpus,
                ex.max_depth,
                ex.distinct_states,
                ex.transitions_checked,
                ex.max_depth_reached,
                ex.complete_closure,
                ex.drained_states_verified,
                ex.leaks,
                ex.double_frees,
                ex.shared_frames,
                ex.quarantine_reuses,
                ex.lock_acquires,
                fmt_opt(&ex.first_divergence),
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "seeded" => {
            let camp = run_lab_multicpu_campaign(seeds, ops, cpus);
            let ok = camp.passed();
            println!(
                concat!(
                    r#"{{"status":{},"evidence_class":"Simulated","subject":"fos-frame-mm::BootFrames","#,
                    r#""seeds":{},"ops_per_seed":{},"cpus":{},"total_ops":{},"#,
                    r#""high_ram_ops":{},"overflow_extent_ops":{},"double_frees_refused":{},"#,
                    r#""shared_frames":{},"quarantine_reuses":{},"leaks":{},"#,
                    r#""lock_acquires":{},"lock_contended":{},"lock_spins":{},"irq_violations":{},"#,
                    r#""first_divergence":{}}}"#
                ),
                json_escape(if ok { "passed" } else { "failed" }),
                camp.seeds,
                camp.ops_per_seed,
                camp.cpus,
                camp.total_ops,
                camp.high_ram_ops,
                camp.overflow_extent_ops,
                camp.double_frees_refused,
                camp.shared_frames,
                camp.quarantine_reuses,
                camp.leaks,
                camp.lock_stats.acquires,
                camp.lock_stats.contended,
                camp.lock_stats.spins,
                camp.lock_stats.irq_violations,
                fmt_opt(&camp.first_divergence),
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "fault-controls" => {
            let fc = run_seeded_fault_controls();
            let ok = fc.passed();
            let items: Vec<String> = fc
                .controls
                .iter()
                .map(|c| {
                    format!(
                        r#"{{"name":{},"caught":{},"diagnostic":{}}}"#,
                        json_escape(c.name),
                        c.caught,
                        json_escape(&c.diagnostic)
                    )
                })
                .collect();
            println!(
                r#"{{"status":{},"evidence_class":"Simulated","subject":"fos-frame-mm::BootFrames","controls":[{}]}}"#,
                json_escape(if ok { "passed" } else { "failed" }),
                items.join(","),
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "all" => {
            let ex = run_exhaustive_small_case(depth);
            let camp2 = run_lab_multicpu_campaign(seeds, ops, 2);
            let camp4 = run_lab_multicpu_campaign(seeds.min(16), ops, 4);
            let fc = run_seeded_fault_controls();
            let ok = ex.passed() && camp2.passed() && camp4.passed() && fc.passed();
            let fc_items: Vec<String> = fc
                .controls
                .iter()
                .map(|c| {
                    format!(
                        r#"{{"name":{},"caught":{},"diagnostic":{}}}"#,
                        json_escape(c.name),
                        c.caught,
                        json_escape(&c.diagnostic)
                    )
                })
                .collect();
            println!(
                concat!(
                    r#"{{"status":{},"evidence_class":"Simulated","subject":"fos-frame-mm::BootFrames","#,
                    r#""exhaustive":{{"passed":{},"frames":{},"cpus":{},"max_depth":{},"distinct_states":{},"transitions_checked":{},"max_depth_reached":{},"complete_closure":{},"drained_states_verified":{},"leaks":{},"double_frees":{},"shared_frames":{},"quarantine_reuses":{},"lock_acquires":{},"first_divergence":{}}},"#,
                    r#""seeded_2cpu":{{"passed":{},"seeds":{},"ops_per_seed":{},"cpus":{},"total_ops":{},"high_ram_ops":{},"overflow_extent_ops":{},"double_frees_refused":{},"shared_frames":{},"quarantine_reuses":{},"leaks":{},"lock_acquires":{},"lock_contended":{},"lock_spins":{},"irq_violations":{},"first_divergence":{}}},"#,
                    r#""seeded_4cpu":{{"passed":{},"seeds":{},"ops_per_seed":{},"cpus":{},"total_ops":{},"high_ram_ops":{},"overflow_extent_ops":{},"double_frees_refused":{},"shared_frames":{},"quarantine_reuses":{},"leaks":{},"lock_acquires":{},"lock_contended":{},"lock_spins":{},"irq_violations":{},"first_divergence":{}}},"#,
                    r#""fault_controls":{{"passed":{},"controls":[{}]}}}}"#
                ),
                json_escape(if ok { "passed" } else { "failed" }),
                ex.passed(),
                ex.frames,
                ex.cpus,
                ex.max_depth,
                ex.distinct_states,
                ex.transitions_checked,
                ex.max_depth_reached,
                ex.complete_closure,
                ex.drained_states_verified,
                ex.leaks,
                ex.double_frees,
                ex.shared_frames,
                ex.quarantine_reuses,
                ex.lock_acquires,
                fmt_opt(&ex.first_divergence),
                camp2.passed(),
                camp2.seeds,
                camp2.ops_per_seed,
                camp2.cpus,
                camp2.total_ops,
                camp2.high_ram_ops,
                camp2.overflow_extent_ops,
                camp2.double_frees_refused,
                camp2.shared_frames,
                camp2.quarantine_reuses,
                camp2.leaks,
                camp2.lock_stats.acquires,
                camp2.lock_stats.contended,
                camp2.lock_stats.spins,
                camp2.lock_stats.irq_violations,
                fmt_opt(&camp2.first_divergence),
                camp4.passed(),
                camp4.seeds,
                camp4.ops_per_seed,
                camp4.cpus,
                camp4.total_ops,
                camp4.high_ram_ops,
                camp4.overflow_extent_ops,
                camp4.double_frees_refused,
                camp4.shared_frames,
                camp4.quarantine_reuses,
                camp4.leaks,
                camp4.lock_stats.acquires,
                camp4.lock_stats.contended,
                camp4.lock_stats.spins,
                camp4.lock_stats.irq_violations,
                fmt_opt(&camp4.first_divergence),
                fc.passed(),
                fc_items.join(","),
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        other => bad_arg(&format!("unknown frm04 subcommand `{other}`")),
    }
}

fn cmd_nuc03_smp(args: &[String]) -> ExitCode {
    let mut seeds = DEFAULT_SMP_LAB_SEEDS;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seeds" => {
                let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--seeds expects u64\"}}"
                    );
                    return ExitCode::from(2);
                };
                seeds = v;
                i += 2;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    json_escape(&format!("unknown argument `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }
    let camp = run_nuc03_smp_lab_campaign(seeds, &DEFAULT_SMP_CPU_COUNTS);
    let fc = run_nuc03_smp_fault_controls();
    let ok = camp.passed() && fc.passed();
    let count_items: Vec<String> = camp
        .per_count
        .iter()
        .map(|r| {
            format!(
                r#"{{"cpus":{},"seeds":{},"unique_locks":{},"dispatches":{},"migrations":{},"steals":{},"wakes":{},"passed":{}}}"#,
                r.cpus,
                r.seeds_run,
                r.unique_queue_locks,
                r.total_dispatches,
                r.total_migrations,
                r.total_steals,
                r.total_wakes,
                r.passed
            )
        })
        .collect();
    let fc_items: Vec<String> = fc
        .controls
        .iter()
        .map(|c| {
            format!(
                r#"{{"name":{},"caught":{},"diagnostic":{}}}"#,
                json_escape(c.name),
                c.caught,
                json_escape(&c.diagnostic)
            )
        })
        .collect();
    println!(
        r#"{{"status":{},"evidence_class":"Simulated","subject":"fos-nucleus-sched::smp::SmpScheduler","offline_topology_passed":{},"deterministic_replay_passed":{},"cpu_counts":[{}],"fault_controls":[{}]}}"#,
        json_escape(if ok { "passed" } else { "failed" }),
        camp.offline_topology_passed,
        camp.deterministic_replay_passed,
        count_items.join(","),
        fc_items.join(","),
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: fos-fuzz <corpus-replay|loader-replay|route-seed|minimize|emit-fixtures|fuzz-campaign|nuc10|g1|frm04|nuc03-smp> ..."
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "corpus-replay" => cmd_corpus_replay(rest),
        "loader-replay" => cmd_loader_replay(rest),
        "route-seed" => cmd_route_seed(rest),
        "minimize" => cmd_minimize(rest),
        "emit-fixtures" => cmd_emit_fixtures(rest),
        "fuzz-campaign" => cmd_fuzz_campaign(rest),
        "nuc10" => cmd_nuc10(rest),
        "g1" => cmd_g1(rest),
        "frm04" => cmd_frm04(rest),
        "nuc03-smp" => cmd_nuc03_smp(rest),
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
