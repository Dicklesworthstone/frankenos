//! `fos-fuzz` CLI entrypoint (`LAB.09` G0: `fos-4xmfd`, `fos-4rf`, `fos-2ii`, `fos-6f8`).
#![forbid(unsafe_code)]

use fos_fuzz::boot_info::{
    BOOT_INFO_BRANCH_TOTAL, BootInfoCoverage, parse_boot_info, seeded_overflowing_extent_bytes,
    valid_boot_info,
};
use fos_fuzz::handle_ops::{
    HANDLE_OPS_BRANCH_TOTAL, HandleOpsCoverage, parse_and_replay_handle_ops,
    seeded_stale_generation_bytes, valid_handle_ops_stream,
};
use fos_fuzz::minimize::{
    DetRng, TargetKind, classify_failure, frozen_g0_corpus, minimize_failure, route_target,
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
    let _ = parse_boot_info(&base_boot_4k, &mut boot_cov);
    let _ = parse_boot_info(&base_boot_16k, &mut boot_cov);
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: fos-fuzz <corpus-replay|loader-replay|route-seed|minimize|emit-fixtures|fuzz-campaign|nuc10> ..."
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
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
