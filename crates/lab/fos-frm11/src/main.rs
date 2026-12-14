//! `fos-frm11` CLI entrypoint (`FRM.11` G0: `fos-g2vf3`, `fos-m69`, `fos-tdm`, `fos-rv5`).
#![forbid(unsafe_code)]

use fos_frm11::{
    MIRI_SURFACE_TABLE, exercise_release_acquire_publication, expected_g0_kani_pin,
    run_bounded_exhaustive_check, run_simd_selftest, verify_kani_pin,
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

fn cmd_miri_surface() -> ExitCode {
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--weaken-guard" => {
                weaken = true;
                i += 1;
            }
            "--depth" => {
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
    // A live receipt: the versions and check count a real Kani run reported.
    let (mut kani, mut rustc, mut cbmc) = (None, None, None);
    let (mut checks, mut unwind) = (None, None);
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--stale-pin" => stale_pin = true,
            "--vacuous" => vacuous = true,
            flag @ ("--observed-kani" | "--observed-rustc" | "--observed-cbmc" | "--checks"
            | "--unwind") => {
                let Some(value) = value else {
                    return invalid(format!("{flag} needs a value"));
                };
                match flag {
                    "--observed-kani" => kani = Some(value),
                    "--observed-rustc" => rustc = Some(value),
                    "--observed-cbmc" => cbmc = Some(value),
                    _ => {
                        let Ok(n) = value.parse::<u32>() else {
                            return invalid(format!("{flag} needs an integer, got `{value}`"));
                        };
                        if flag == "--checks" {
                            checks = Some(n);
                        } else {
                            unwind = Some(n);
                        }
                    }
                }
                i += 1;
            }
            other => return invalid(format!("unknown arg `{other}`")),
        }
        i += 1;
    }
    let expected = expected_g0_kani_pin("0123456789abcdef");
    let mut observed = expected.clone();
    let live = kani.is_some() || rustc.is_some() || cbmc.is_some();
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
    let props = match (live, checks) {
        (true, Some(n)) => n as usize,
        _ if vacuous => 0,
        _ => 2,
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
    let mut kill_switch = false;
    let mut inject_mismatch = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--isa" => {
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: fos-frm11 <miri-surface|bounded-check|kani-pin-check|simd-selftest> ...");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "miri-surface" => cmd_miri_surface(),
        "bounded-check" => cmd_bounded_check(rest),
        "kani-pin-check" => cmd_kani_pin_check(rest),
        "simd-selftest" => cmd_simd_selftest(rest),
        other => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&format!("unknown subcommand `{other}`"))
            );
            ExitCode::from(2)
        }
    }
}
