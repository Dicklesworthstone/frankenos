//! `fos-frm11` CLI entrypoint (`FRM.11` G0: `fos-g2vf3`, `fos-m69`, `fos-tdm`, `fos-rv5`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_frm11::{
    MIRI_EXCLUDED_INSTRUCTIONS, MIRI_SURFACE_TABLE, exercise_release_acquire_publication,
    expected_g0_kani_pin, run_bounded_exhaustive_check, run_g1_allocator_translation_harness,
    run_g1_ring_generation_harness, run_simd_selftest, verify_kani_pin,
};
use std::env;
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

fn cmd_miri_surface(args: &[String]) -> ExitCode {
    if !args.is_empty() {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
            jesc(&format!("unexpected arguments for miri-surface: {args:?}"))
        );
        return ExitCode::from(2);
    }
    let rows: Vec<String> = MIRI_SURFACE_TABLE
        .iter()
        .map(|r| {
            format!(
                "{{\"component\":{},\"path\":{},\"disposition\":{},\"alternate_checker\":{},\"miri_substitutes_qualify_hardware\":{}}}",
                jesc(r.component),
                jesc(r.path),
                jesc(r.disposition.as_str()),
                jesc(r.alternate_checker),
                r.miri_substitutes_qualify_hardware
            )
        })
        .collect();
    let pub_ok = exercise_release_acquire_publication(0x464f_5331_3147_3001).is_ok();
    println!(
        "{{\"status\":{},\"evidence_class\":\"Static+Simulated\",\"row_count\":{},\"publication_ok\":{},\"rows\":[{}]}}",
        jesc(if pub_ok { "passed" } else { "failed" }),
        MIRI_SURFACE_TABLE.len(),
        pub_ok,
        rows.join(",")
    );
    if pub_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_bounded_check(args: &[String]) -> ExitCode {
    let mut weaken = false;
    let mut depth = 5u32;
    let mut depth_set = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--weaken-guard" => {
                weaken = true;
                i += 1;
            }
            "--depth" => {
                if depth_set {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --depth\"}}"
                    );
                    return ExitCode::from(2);
                }
                depth_set = true;
                let Some(raw) = args.get(i + 1) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--depth requires u32\"}}"
                    );
                    return ExitCode::from(2);
                };
                match raw.parse::<u32>() {
                    Ok(v) if (1..=8).contains(&v) => depth = v,
                    _ => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("invalid --depth `{raw}` (allowed 1..=8)"))
                        );
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }
    let rep = run_bounded_exhaustive_check(depth, weaken);
    let ce = match &rep.counterexample {
        Some(c) => jesc(c),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"weaken_guard\":{},\"unwind_bound\":{},\"transitions_checked\":{},\"pt_cases_checked\":{},\"ring_cases_checked\":{},\"counterexample\":{}}}",
        jesc(rep.status),
        rep.weaken_guard,
        rep.unwind_bound,
        rep.transitions_checked,
        rep.pt_cases_checked,
        rep.ring_cases_checked,
        ce
    );
    if rep.status == "passed" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_kani_pin_check(args: &[String]) -> ExitCode {
    let invalid = |message: String| {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
            jesc(&message)
        );
        ExitCode::from(2)
    };
    let mut stale_pin = false;
    let mut vacuous = false;
    // A live receipt: the versions, source digest, and check count a real Kani run reported.
    let (mut kani, mut rustc, mut cbmc) = (None, None, None);
    let (mut checks, mut unwind) = (None, None);
    let (mut expected_src_sha, mut observed_src_sha) = (None, None);
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--stale-pin" => stale_pin = true,
            "--vacuous" => vacuous = true,
            flag @ ("--observed-kani"
            | "--observed-rustc"
            | "--observed-cbmc"
            | "--checks"
            | "--unwind"
            | "--expected-source-sha256"
            | "--observed-source-sha256") => {
                let Some(value) = value else {
                    return invalid(format!("{flag} needs a value"));
                };
                match flag {
                    "--observed-kani" => {
                        if kani.replace(value).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                    "--observed-rustc" => {
                        if rustc.replace(value).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                    "--observed-cbmc" => {
                        if cbmc.replace(value).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                    "--expected-source-sha256" => {
                        if value.is_empty() {
                            return invalid(format!("{flag} must be non-empty"));
                        }
                        if expected_src_sha.replace(value).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                    "--observed-source-sha256" => {
                        if value.is_empty() {
                            return invalid(format!("{flag} must be non-empty"));
                        }
                        if observed_src_sha.replace(value).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                    _ => {
                        let Ok(n) = value.parse::<u32>() else {
                            return invalid(format!("{flag} needs an integer, got `{value}`"));
                        };
                        if flag == "--checks" {
                            if checks.replace(n).is_some() {
                                return invalid(format!("duplicate {flag}"));
                            }
                        } else if unwind.replace(n).is_some() {
                            return invalid(format!("duplicate {flag}"));
                        }
                    }
                }
                i += 1;
            }
            other => return invalid(format!("unknown arg `{other}`")),
        }
        i += 1;
    }
    if expected_src_sha.is_some() != observed_src_sha.is_some() {
        return invalid(
            "source digest checks require both --expected-source-sha256 and --observed-source-sha256"
                .to_string(),
        );
    }
    let expected = expected_g0_kani_pin(expected_src_sha.as_deref().unwrap_or("0123456789abcdef"));
    let mut observed = expected.clone();
    if let Some(obs_sha) = observed_src_sha {
        observed.source_sha256 = obs_sha;
    }
    let live =
        kani.is_some() || rustc.is_some() || cbmc.is_some() || checks.is_some() || unwind.is_some();
    if live {
        let (Some(k), Some(r), Some(c), Some(_), Some(u)) = (kani, rustc, cbmc, checks, unwind)
        else {
            return invalid(
                "a live receipt needs --observed-kani, --observed-rustc, --observed-cbmc, \
                 --checks and --unwind"
                    .to_string(),
            );
        };
        observed.kani_version = k;
        observed.rustc_driver = r;
        observed.cbmc_solver = c;
        observed.unwind_bound = u;
    }
    if stale_pin {
        observed.kani_version = "0.58.0-stale".to_string();
    }
    let props = if vacuous {
        0
    } else {
        match (live, checks) {
            (true, Some(n)) => n as usize,
            _ => 2,
        }
    };
    let res = verify_kani_pin(&expected, &observed, props);
    println!(
        "{{\"status\":{},\"evidence_class\":\"Static\",\"code\":{},\"message\":{}}}",
        jesc(if res.valid { "passed" } else { "failed" }),
        jesc(res.code),
        jesc(&res.message)
    );
    if res.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_simd_selftest(args: &[String]) -> ExitCode {
    let mut isa: &'static str = "aarch64";
    let mut isa_set = false;
    let mut kill_switch = false;
    let mut inject_mismatch = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--isa" => {
                if isa_set {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"duplicate --isa\"}}"
                    );
                    return ExitCode::from(2);
                }
                isa_set = true;
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"--isa requires x86_64 or aarch64\"}}"
                    );
                    return ExitCode::from(2);
                };
                isa = match val {
                    "x86_64" => "x86_64",
                    "aarch64" => "aarch64",
                    other => {
                        println!(
                            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                            jesc(&format!("unsupported --isa `{other}`"))
                        );
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--kill-switch-scalar" => {
                kill_switch = true;
                i += 1;
            }
            "--inject-mismatch" => {
                inject_mismatch = true;
                i += 1;
            }
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }
    match run_simd_selftest(isa, kill_switch, inject_mismatch) {
        Ok(rep) => {
            let fb = match &rep.fallback_evidence {
                Some(e) => jesc(e),
                None => "null".to_string(),
            };
            println!(
                "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"kernel\":{},\"isa\":{},\"cpu_supported_route\":{},\"executed_route\":{},\"kill_switch_scalar\":{},\"kat_passed\":{},\"differential_passed\":{},\"fallback_evidence\":{},\"marker\":{}}}",
                jesc(rep.kernel),
                jesc(rep.isa),
                jesc(rep.cpu_supported_route),
                jesc(rep.executed_route),
                rep.kill_switch_scalar,
                rep.kat_passed,
                rep.differential_passed,
                fb,
                jesc(&rep.marker)
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_g1_ring_harness(args: &[String]) -> ExitCode {
    let mut inject_race = false;
    let mut weaken = false;
    for arg in args {
        match arg.as_str() {
            "--inject-gen-race" => inject_race = true,
            "--weaken-guard" => weaken = true,
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }
    let rep = run_g1_ring_generation_harness(inject_race, weaken);
    let ce = match &rep.counterexample {
        Some(c) => jesc(c),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"FixtureReadiness\",\"qualifies_frm11_integration\":false,\"code\":{},\"slots_checked\":{},\"generation_race_injected\":{},\"guard_weakened\":{},\"reuse_caught\":{},\"miri_excluded_count\":{},\"counterexample\":{}}}",
        jesc(rep.status),
        jesc(rep.code),
        rep.slots_checked,
        rep.generation_race_injected,
        rep.guard_weakened,
        rep.reuse_caught,
        rep.miri_excluded_count,
        ce,
    );
    if rep.status == "passed" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_g1_alloc_translate(args: &[String]) -> ExitCode {
    let mut inject_stale = false;
    for arg in args {
        match arg.as_str() {
            "--inject-stale-reuse" => inject_stale = true,
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unknown arg `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    }
    let rep = run_g1_allocator_translation_harness(inject_stale);
    let ce = match &rep.counterexample {
        Some(c) => jesc(c),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"FixtureReadiness\",\"qualifies_frm11_integration\":false,\"code\":{},\"frames_checked\":{},\"stale_reuse_injected\":{},\"counterexample\":{}}}",
        jesc(rep.status),
        jesc(rep.code),
        rep.frames_checked,
        rep.stale_reuse_injected,
        ce,
    );
    if rep.status == "passed" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_g1_miri_exclusions(args: &[String]) -> ExitCode {
    let isa_filter = if args.is_empty() {
        None
    } else if args.len() == 2 && args[0] == "--isa" {
        match args[1].as_str() {
            "x86_64" | "aarch64" => Some(args[1].as_str()),
            other => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                    jesc(&format!("unsupported --isa `{other}`"))
                );
                return ExitCode::from(2);
            }
        }
    } else {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"usage: g1-miri-exclusions [--isa x86_64|aarch64]\"}}"
        );
        return ExitCode::from(2);
    };
    let rows: Vec<String> = MIRI_EXCLUDED_INSTRUCTIONS
        .iter()
        .filter(|r| isa_filter.is_none_or(|isa| r.isa == isa))
        .map(|r| {
            format!(
                "{{\"isa\":{},\"instruction\":{},\"category\":{},\"exclusion_reason\":{},\"alternate_checker\":{}}}",
                jesc(r.isa),
                jesc(r.instruction),
                jesc(r.category),
                jesc(r.exclusion_reason),
                jesc(r.alternate_checker),
            )
        })
        .collect();
    println!(
        "{{\"status\":\"passed\",\"evidence_class\":\"FixtureReadiness\",\"qualifies_frm11_integration\":false,\"classification\":\"unsupported_instruction\",\"excluded_count\":{},\"rows\":[{}]}}",
        rows.len(),
        rows.join(",")
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"arguments must be valid UTF-8\"}}"
                );
                return ExitCode::from(2);
            }
        }
    }
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: fos-frm11 <miri-surface|bounded-check|kani-pin-check|simd-selftest> ...");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "miri-surface" => cmd_miri_surface(rest),
        "bounded-check" => cmd_bounded_check(rest),
        "kani-pin-check" => cmd_kani_pin_check(rest),
        "simd-selftest" => cmd_simd_selftest(rest),
        "g1-ring-harness" => cmd_g1_ring_harness(rest),
        "g1-alloc-translate" => cmd_g1_alloc_translate(rest),
        "g1-miri-exclusions" => cmd_g1_miri_exclusions(rest),
        other => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&format!("unknown subcommand `{other}`"))
            );
            ExitCode::from(2)
        }
    }
}
