//! Integrated E2E contract test for `NUC.02` (`fos-wcev`).
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::Rights;
use fos_nucleus_region::{
    Budget, CancelKind, ROOT_REGION, RegionError, RegionOp, RegionReply, RegionRuntime, Traffic,
};

#[test]
fn nuc02_e2e_harness_passes_controls() {
    let mut budget = AllocBudget::unlimited();
    let root = Budget {
        cost: 20,
        cpu: 24,
        traffic: Traffic {
            io_bytes: 1024,
            io_ops: 16,
            network_bytes: 512,
            audit_bytes: 256,
        },
        memory_guarantee: 12,
        memory_limit: 12,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root, true, 4096, &mut budget).unwrap();

    let c1 = match rt
        .step(
            RegionOp::CarveBudget(
                ROOT_REGION,
                Budget {
                    cost: 8,
                    cpu: 10,
                    traffic: Traffic {
                        io_bytes: 256,
                        io_ops: 4,
                        network_bytes: 128,
                        audit_bytes: 64,
                    },
                    memory_guarantee: 4,
                    memory_limit: 8,
                    priority_ceiling: 8,
                    deadline: 90,
                },
            ),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("c1"),
    };
    let c2 = match rt
        .step(
            RegionOp::CarveBudget(
                ROOT_REGION,
                Budget {
                    cost: 6,
                    cpu: 8,
                    traffic: Traffic::ZERO,
                    memory_guarantee: 4,
                    memory_limit: 8,
                    priority_ceiling: 6,
                    deadline: 90,
                },
            ),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("c2"),
    };

    // Create in c1, attenuate, transfer to c2 (home remains c1!), close c1 -> foreign alias in c2 returns Revoked!
    let h0 = match rt.step(RegionOp::Create(c1, 77), &mut budget).unwrap() {
        RegionReply::Handle(h) => h,
        _ => panic!("h0"),
    };
    let h1 = match rt
        .step(
            RegionOp::Duplicate(h0, Rights::READ.union(Rights::TRANSFER)),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Handle(h) => h,
        _ => panic!("h1"),
    };
    let foreign = match rt.step(RegionOp::Transfer(h1, c2), &mut budget).unwrap() {
        RegionReply::Handle(h) => h,
        _ => panic!("foreign"),
    };
    rt.step(RegionOp::Cancel(c1), &mut budget).unwrap();
    rt.step(RegionOp::Drain(c1), &mut budget).unwrap();
    rt.step(RegionOp::Finalize(c1), &mut budget).unwrap();
    rt.step(RegionOp::Close(c1), &mut budget).unwrap();

    assert_eq!(
        rt.step(RegionOp::Read(foreign), &mut budget),
        Err(RegionError::Revoked)
    );
    // Foreign owner c2 can still release its inert revoked entry, freeing memory & teardown reserve!
    rt.step(RegionOp::Release(foreign), &mut budget).unwrap();
    assert_eq!(rt.accounts()[c2].memory_local, 0);

    // Advance past deadline (90) -> c2 cancels with Deadline!
    rt.step(RegionOp::AdvanceTo(90), &mut budget).unwrap();
    assert_eq!(rt.accounts()[c2].first_cancel, Some(CancelKind::Deadline));
    rt.step(RegionOp::Drain(c2), &mut budget).unwrap();
    rt.step(RegionOp::Finalize(c2), &mut budget).unwrap();
    rt.step(RegionOp::Close(c2), &mut budget).unwrap();

    rt.verify_invariants().unwrap();
    let census = rt.census();
    assert_eq!(census.live_regions, 1);
    assert_eq!(census.closed_tombstones, 2);
    assert_eq!(census.live_handles, 0);

    // Invoke `NUC.13 G1` (`fos-2sxk`) integrated E2E harness against compiled `fos-nucleus-region`.
    let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_fos-nucleus-region");
    // Keep observations from this Cargo binary in the bound libtest receipt.
    // Run before the full suites so an earlier disagreement cannot hide them.
    if std::env::var_os("FOS_G1_RUN").is_some() {
        // Pin Cargo's file across the Python runner. A command-line pathname
        // alone cannot establish that the observations came from this build.
        let subject = std::fs::File::open(bin).expect("open the region executable built by Cargo");
        let trace = std::process::Command::new("python3")
            .arg("-IB")
            .arg(root_dir.join("scripts/g1_invariants_evidence.py"))
            .arg("--region")
            .current_dir(std::path::Path::new(bin).parent().unwrap())
            .stdin(subject)
            .output()
            .expect("execute the region invariant cases");
        print!("{}", std::str::from_utf8(&trace.stdout).unwrap());
        assert!(
            trace.status.success(),
            "region invariant observation failed: {}",
            String::from_utf8_lossy(&trace.stderr)
        );
    }
    let out = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc13_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc13_e2e.py");
    assert!(
        out.status.success(),
        "scripts/test_nuc13_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    // Invoke `NUC.07 G1` (`fos-v955`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_07 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc07_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc07_e2e.py");
    assert!(
        out_07.status.success(),
        "scripts/test_nuc07_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_07.status.code(),
        String::from_utf8_lossy(&out_07.stdout),
        String::from_utf8_lossy(&out_07.stderr),
    );

    // Invoke `NUC.08 G1` (`fos-ekdc`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_08 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc08_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc08_e2e.py");
    assert!(
        out_08.status.success(),
        "scripts/test_nuc08_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_08.status.code(),
        String::from_utf8_lossy(&out_08.stdout),
        String::from_utf8_lossy(&out_08.stderr),
    );

    // Invoke `NUC.17 G1` (`fos-zn9w`) integrated E2E harness against compiled `fos-nucleus-region` + `abi/native.toml`.
    let out_17 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc17_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc17_e2e.py");
    assert!(
        out_17.status.success(),
        "scripts/test_nuc17_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_17.status.code(),
        String::from_utf8_lossy(&out_17.stdout),
        String::from_utf8_lossy(&out_17.stderr),
    );

    // Invoke `NUC.11 G1` (`fos-ybnd`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_11 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc11_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc11_e2e.py");
    assert!(
        out_11.status.success(),
        "scripts/test_nuc11_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_11.status.code(),
        String::from_utf8_lossy(&out_11.stdout),
        String::from_utf8_lossy(&out_11.stderr),
    );

    // Invoke `NUC.20 G1` (`fos-n37n`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_20 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc20_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc20_e2e.py");
    assert!(
        out_20.status.success(),
        "scripts/test_nuc20_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_20.status.code(),
        String::from_utf8_lossy(&out_20.stdout),
        String::from_utf8_lossy(&out_20.stderr),
    );

    // Invoke `NUC.12 G1` (`fos-1m35`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_12 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc12_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc12_e2e.py");
    assert!(
        out_12.status.success(),
        "scripts/test_nuc12_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_12.status.code(),
        String::from_utf8_lossy(&out_12.stdout),
        String::from_utf8_lossy(&out_12.stderr),
    );

    // Invoke `SEC.02 G1→G2` (`fos-rbpb`, `fos-qiva4`) harness unit controls & compiled binary E2E.
    let out_sec02_unit = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sec02_e2e.py", "--unit"])
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sec02_e2e.py --unit");
    assert!(
        out_sec02_unit.status.success(),
        "scripts/test_sec02_e2e.py --unit failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sec02_unit.status.code(),
        String::from_utf8_lossy(&out_sec02_unit.stdout),
        String::from_utf8_lossy(&out_sec02_unit.stderr),
    );
    let out_sec02 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sec02_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sec02_e2e.py");
    assert!(
        out_sec02.status.success(),
        "scripts/test_sec02_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sec02.status.code(),
        String::from_utf8_lossy(&out_sec02.stdout),
        String::from_utf8_lossy(&out_sec02.stderr),
    );

    // Invoke `STO.02 G1` (`fos-7imd`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sto02 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sto02_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sto02_e2e.py");
    assert!(
        out_sto02.status.success(),
        "scripts/test_sto02_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sto02.status.code(),
        String::from_utf8_lossy(&out_sto02.stdout),
        String::from_utf8_lossy(&out_sto02.stderr),
    );

    // Invoke `NUC.19 G1` (`fos-05yk`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_nuc19 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc19_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc19_e2e.py");
    assert!(
        out_nuc19.status.success(),
        "scripts/test_nuc19_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_nuc19.status.code(),
        String::from_utf8_lossy(&out_nuc19.stdout),
        String::from_utf8_lossy(&out_nuc19.stderr),
    );

    // Invoke `NUC.16 G1` (`fos-l3u0`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_nuc16 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc16_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc16_e2e.py");
    assert!(
        out_nuc16.status.success(),
        "scripts/test_nuc16_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_nuc16.status.code(),
        String::from_utf8_lossy(&out_nuc16.stdout),
        String::from_utf8_lossy(&out_nuc16.stderr),
    );

    // Invoke `SEC.04 G1` (`fos-t0tp`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sec04 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sec04_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sec04_e2e.py");
    assert!(
        out_sec04.status.success(),
        "scripts/test_sec04_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sec04.status.code(),
        String::from_utf8_lossy(&out_sec04.stdout),
        String::from_utf8_lossy(&out_sec04.stderr),
    );

    // Invoke `NUC.09 G1` (`fos-hpjh`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_nuc09 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_nuc09_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_nuc09_e2e.py");
    assert!(
        out_nuc09.status.success(),
        "scripts/test_nuc09_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_nuc09.status.code(),
        String::from_utf8_lossy(&out_nuc09.stdout),
        String::from_utf8_lossy(&out_nuc09.stderr),
    );

    // Invoke `SEC.03 G1` (`fos-ps5e`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sec03 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sec03_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sec03_e2e.py");
    assert!(
        out_sec03.status.success(),
        "scripts/test_sec03_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sec03.status.code(),
        String::from_utf8_lossy(&out_sec03.stdout),
        String::from_utf8_lossy(&out_sec03.stderr),
    );

    // Invoke `STO.03 G1` (`fos-v7py`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sto03 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sto03_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sto03_e2e.py");
    assert!(
        out_sto03.status.success(),
        "scripts/test_sto03_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sto03.status.code(),
        String::from_utf8_lossy(&out_sto03.stdout),
        String::from_utf8_lossy(&out_sto03.stderr),
    );

    // Invoke `NET.01 G1` (`fos-s9u8`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_net01 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_net01_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_net01_e2e.py");
    assert!(
        out_net01.status.success(),
        "scripts/test_net01_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_net01.status.code(),
        String::from_utf8_lossy(&out_net01.stdout),
        String::from_utf8_lossy(&out_net01.stderr),
    );

    // Invoke `GFT.02 G1` (`fos-anw5`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_gft02 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_gft02_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_gft02_e2e.py");
    assert!(
        out_gft02.status.success(),
        "scripts/test_gft02_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_gft02.status.code(),
        String::from_utf8_lossy(&out_gft02.stdout),
        String::from_utf8_lossy(&out_gft02.stderr),
    );

    // Invoke `STA.01 G1` (`fos-dfr3`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sta01 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sta01_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sta01_e2e.py");
    assert!(
        out_sta01.status.success(),
        "scripts/test_sta01_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sta01.status.code(),
        String::from_utf8_lossy(&out_sta01.stdout),
        String::from_utf8_lossy(&out_sta01.stderr),
    );

    // Invoke `RTM.07 G1` (`fos-5jsv`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_rtm07 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_rtm07_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_rtm07_e2e.py");
    assert!(
        out_rtm07.status.success(),
        "scripts/test_rtm07_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_rtm07.status.code(),
        String::from_utf8_lossy(&out_rtm07.stdout),
        String::from_utf8_lossy(&out_rtm07.stderr),
    );

    // Invoke `STO.01 G1` (`fos-cg3i`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sto01 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sto01_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sto01_e2e.py");
    assert!(
        out_sto01.status.success(),
        "scripts/test_sto01_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sto01.status.code(),
        String::from_utf8_lossy(&out_sto01.stdout),
        String::from_utf8_lossy(&out_sto01.stderr),
    );

    // Invoke `GFT.03 G1` (`fos-5tj1`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_gft03 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_gft03_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_gft03_e2e.py");
    assert!(
        out_gft03.status.success(),
        "scripts/test_gft03_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_gft03.status.code(),
        String::from_utf8_lossy(&out_gft03.stdout),
        String::from_utf8_lossy(&out_gft03.stderr),
    );

    // Invoke `RTM.01 G1` (`fos-g9o8`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_rtm01 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_rtm01_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_rtm01_e2e.py");
    assert!(
        out_rtm01.status.success(),
        "scripts/test_rtm01_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_rtm01.status.code(),
        String::from_utf8_lossy(&out_rtm01.stdout),
        String::from_utf8_lossy(&out_rtm01.stderr),
    );

    // Invoke `NET.02 G1` (`fos-qq65`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_net02 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_net02_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_net02_e2e.py");
    assert!(
        out_net02.status.success(),
        "scripts/test_net02_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_net02.status.code(),
        String::from_utf8_lossy(&out_net02.stdout),
        String::from_utf8_lossy(&out_net02.stderr),
    );

    // Invoke `NET.03 G1` (`fos-1pj3`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_net03 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_net03_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_net03_e2e.py");
    assert!(
        out_net03.status.success(),
        "scripts/test_net03_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_net03.status.code(),
        String::from_utf8_lossy(&out_net03.stdout),
        String::from_utf8_lossy(&out_net03.stderr),
    );

    // Invoke `STO.04 G1` (`fos-23an`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sto04 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sto04_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sto04_e2e.py");
    assert!(
        out_sto04.status.success(),
        "scripts/test_sto04_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sto04.status.code(),
        String::from_utf8_lossy(&out_sto04.stdout),
        String::from_utf8_lossy(&out_sto04.stderr),
    );

    // Invoke `STO.06 G1` (`fos-1jp4`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sto06 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sto06_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sto06_e2e.py");
    assert!(
        out_sto06.status.success(),
        "scripts/test_sto06_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sto06.status.code(),
        String::from_utf8_lossy(&out_sto06.stdout),
        String::from_utf8_lossy(&out_sto06.stderr),
    );

    // Invoke `DRV.01 G1` (`fos-p8wd`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_drv01 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_drv01_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_drv01_e2e.py");
    assert!(
        out_drv01.status.success(),
        "scripts/test_drv01_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_drv01.status.code(),
        String::from_utf8_lossy(&out_drv01.stdout),
        String::from_utf8_lossy(&out_drv01.stderr),
    );

    // Invoke `STA.03 G1` (`fos-fmnk`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_sta03 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_sta03_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_sta03_e2e.py");
    assert!(
        out_sta03.status.success(),
        "scripts/test_sta03_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_sta03.status.code(),
        String::from_utf8_lossy(&out_sta03.stdout),
        String::from_utf8_lossy(&out_sta03.stderr),
    );

    // Invoke `AGT.04 G1` (`fos-h1h`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_agt04 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_agt04_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_agt04_e2e.py");
    assert!(
        out_agt04.status.success(),
        "scripts/test_agt04_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_agt04.status.code(),
        String::from_utf8_lossy(&out_agt04.stdout),
        String::from_utf8_lossy(&out_agt04.stderr),
    );

    // Invoke `AGT.06 G1` (`fos-808v`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_agt06 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_agt06_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_agt06_e2e.py");
    assert!(
        out_agt06.status.success(),
        "scripts/test_agt06_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_agt06.status.code(),
        String::from_utf8_lossy(&out_agt06.stdout),
        String::from_utf8_lossy(&out_agt06.stderr),
    );

    // Invoke `AGT.05 G1` (`fos-r3oy`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_agt05 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_agt05_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_agt05_e2e.py");
    assert!(
        out_agt05.status.success(),
        "scripts/test_agt05_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_agt05.status.code(),
        String::from_utf8_lossy(&out_agt05.stdout),
        String::from_utf8_lossy(&out_agt05.stderr),
    );

    // Invoke `GFT.07 G1` (`fos-kfre`) integrated E2E harness against compiled `fos-nucleus-region`.
    let out_gft07 = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_gft07_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root_dir)
        .output()
        .expect("run scripts/test_gft07_e2e.py");
    assert!(
        out_gft07.status.success(),
        "scripts/test_gft07_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out_gft07.status.code(),
        String::from_utf8_lossy(&out_gft07.stdout),
        String::from_utf8_lossy(&out_gft07.stderr),
    );
}

/// `fos-wcev`: the scripted NUC.02 rows driven by this crate's CLI match the expectation
/// tables in `scripts/test_nuc02_e2e.py`, every frozen case is accounted for, and a missing
/// binary is reported as did-not-run, never as a pass. The fos-refine rows run from that
/// crate's own tests.
#[cfg(not(miri))]
#[test]
fn fos_wcev_scripted_rows_match_independent_expectations() {
    let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let run = |bin: &str| {
        std::process::Command::new("python3")
            .args(["-IB", "scripts/test_nuc02_e2e.py", "--lane", "simulated"])
            .args(["--scope", "region", "--region-bin", bin])
            .current_dir(&root_dir)
            .output()
            .expect("run scripts/test_nuc02_e2e.py")
    };
    let out = run(env!("CARGO_BIN_EXE_fos-nucleus-region"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "scripts/test_nuc02_e2e.py failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
    );
    for want in [
        "\"status\": \"passed\"",
        "\"cases_expected\": 10",
        "\"cases_passed\": 10",
        "\"cases_failed\": 0",
        "\"cases_unrun\": 0",
        "\"gaps\": []",
    ] {
        assert!(stdout.contains(want), "missing {want} in:\n{stdout}");
    }

    let missing = run("crates/nucleus/fos-nucleus-region/no-such-binary");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stdout).contains("\"status\": \"did-not-run\""));
}
