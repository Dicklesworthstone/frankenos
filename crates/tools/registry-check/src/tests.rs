use super::*;
use Group::*;
use Reason::*;

const fn target(package: &'static str, kind: &'static str, name: &'static str) -> Target<'static> {
    Target {
        package,
        kind,
        name,
    }
}

// Review against Cargo metadata, including the binaries and integration tests.
const TARGETS: &[Target<'_>] = &[
    target("fos-seam", "lib", "fos_seam"),
    target("fos-reference", "lib", "fos_reference"),
    target("fos-reference", "test", "lifetime"),
    target("fos-lab", "lib", "fos_lab"),
    target("fos-lab", "bin", "fos-lab"),
    target("fos-lab", "bin", "spark-replay"),
    target("fos-lab", "test", "controls"),
    target("fos-lab", "test", "cpu"),
    target("fos-lab", "test", "locking"),
    target("fos-lab", "test", "replay"),
    target("fos-seam-hosted", "lib", "fos_seam_hosted"),
    target("fos-seam-hosted", "test", "services"),
    target("registry-check", "lib", "registry_check"),
    target("registry-check", "bin", "registry-check"),
    target("registry-check", "test", "gov02_e2e"),
    target("registry-check", "test", "graft"),
];

const fn edge(from: &'static str, to: &'static str, kind: &'static str) -> Edge<'static> {
    Edge { from, to, kind }
}

const RIGHTS: Invariant<'_> = Invariant {
    id: "FOS-INV-03",
    owner: "NUC.01",
    checker: "fos_lab::oracle::Fault::Rights",
};
const CLOSE: Invariant<'_> = Invariant {
    id: "FOS-INV-04",
    owner: "NUC.02",
    checker: "fos_lab::oracle::Fault::Quiescence",
};
const M1: Subject<'_> = Subject {
    model: "M1",
    task: "NUC.02",
    gate: "G0",
};
const M2: Subject<'_> = Subject {
    model: "M2",
    task: "NUC.01",
    gate: "G0",
};

fn requirements() -> Requirements<'static> {
    const RULES: Requirements<'static> = Requirements {
        targets: TARGETS,
        invariants: &[RIGHTS, CLOSE],
        subjects: &[(M1, "NUC.02"), (M2, "NUC.01")],
        allowed_edges: &[
            edge("fos-lab", "fos-seam", "normal"),
            edge("fos-lab", "fos-reference", "normal"),
            edge("fos-seam-hosted", "fos-seam", "normal"),
            edge("fos-seam-hosted", "fos-lab", "dev"),
        ],
    };
    RULES
}

// The input order deliberately differs from the contract. The first error
// must identify a candidate row, not the position of its key in the contract.
fn scaffold() -> Observations<'static> {
    const ROWS: Observations<'static> = Observations {
        targets: &[
            (target("fos-seam", "lib", "fos_seam"), true),
            (target("fos-reference", "lib", "fos_reference"), true),
            (target("fos-reference", "test", "lifetime"), true),
            (target("fos-lab", "lib", "fos_lab"), true),
            (target("fos-lab", "bin", "fos-lab"), true),
            (target("fos-lab", "bin", "spark-replay"), true),
            (target("fos-lab", "test", "controls"), true),
            (target("fos-lab", "test", "cpu"), true),
            (target("fos-lab", "test", "locking"), true),
            (target("fos-lab", "test", "replay"), true),
            (target("fos-seam-hosted", "lib", "fos_seam_hosted"), true),
            (target("fos-seam-hosted", "test", "services"), true),
            (target("registry-check", "lib", "registry_check"), true),
            (target("registry-check", "bin", "registry-check"), true),
            (target("registry-check", "test", "gov02_e2e"), true),
            (target("registry-check", "test", "graft"), true),
        ],
        invariants: &[CLOSE, RIGHTS],
        subjects: &[(M2, Some("NUC.01")), (M1, Some("NUC.02"))],
        edges: &[
            edge("fos-lab", "fos-reference", "normal"),
            edge("fos-lab", "fos-seam", "normal"),
            edge("fos-seam-hosted", "fos-seam", "normal"),
            edge("fos-seam-hosted", "fos-lab", "dev"),
        ],
    };
    ROWS
}

fn expect(case: &str, rows: Observations<'_>, group: Group, row: usize, reason: Reason) {
    let expected = Err(Finding { group, row, reason });
    let observed = check_scaffold(&requirements(), &rows);
    eprintln!("fixture=G0 case={case} expected={expected:?} observed={observed:?}");
    assert_eq!(observed, expected, "{case}");
}

#[test]
fn workspace_lint_rejects_unsafe_probe() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = std::process::Command::new("python3")
        .args(["-IB", "scripts/gov01_scaffold.py"])
        .current_dir(root)
        .output()?;
    let events = std::str::from_utf8(&output.stdout)?;
    for line in events.lines() {
        if !line.starts_with("row=gov01 ") {
            return Err("unexpected GOV.01 output".into());
        }
        println!("{line}");
    }
    if !output.status.success() || events.lines().count() != 2 {
        return Err(format!("GOV.01 workspace probe incomplete ({})", output.status).into());
    }
    Ok(())
}

#[test]
fn live_cargo_edges_follow_the_scaffold_policy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = std::process::Command::new("python3")
        .args(["-IB", "scripts/cargo_inventory.py", "--scaffold-edges"])
        .current_dir(root)
        .output()
        .expect("launch the locked Cargo inventory");
    assert!(
        output.status.success(),
        "Cargo inventory failed: {}",
        output.status
    );
    let text = std::str::from_utf8(&output.stdout).expect("UTF-8 Cargo edges");
    let mut edges = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(from), Some(to), Some(kind), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            panic!("malformed Cargo edge");
        };
        edges.push(Edge { from, to, kind });
    }
    assert!(!edges.is_empty(), "empty workspace observation");
    let observed = Observations {
        edges: &edges,
        ..scaffold()
    };
    assert_eq!(check_scaffold(&requirements(), &observed), Ok(()));
    eprintln!("fixture=G0 case=cargo-edges observed={}", edges.len());

    // The target list alone cannot catch a new dependency on an existing crate.
    edges.push(edge("fos-reference", "fos-seam", "build"));
    expect(
        "cargo-reference-build",
        Observations {
            edges: &edges,
            ..scaffold()
        },
        Edges,
        edges.len(),
        ForbiddenEdge,
    );
}

#[test]
fn accepts_the_safe_scaffold_including_the_hosted_test_edge() {
    let rows = scaffold();
    assert_eq!(check_scaffold(&requirements(), &rows), Ok(()));
    eprintln!(
        "fixture=G0 case=valid targets={} invariants=2 subjects=2 edges=4 observed=accepted",
        rows.targets.len()
    );
}

#[test]
fn unsafe_binary_cannot_borrow_its_library_policy() {
    let mut targets = scaffold().targets.to_vec();
    targets[5].1 = false;
    expect(
        "unsafe-replay",
        Observations {
            targets: &targets,
            ..scaffold()
        },
        Targets,
        6,
        UnsafeAllowed,
    );
}

#[test]
fn missing_and_retyped_targets_fail_closed() {
    let mut targets = scaffold().targets.to_vec();
    targets[2].0.kind = "bin";
    expect(
        "retyped-test",
        Observations {
            targets: &targets,
            ..scaffold()
        },
        Targets,
        3,
        Unexpected,
    );
    targets.remove(2);
    expect(
        "omitted-test",
        Observations {
            targets: &targets,
            ..scaffold()
        },
        Targets,
        3,
        Missing,
    );
}

#[test]
fn distinguishes_an_unknown_checker_from_an_incorrect_binding() {
    for (case, checker, reason) in [
        (
            "nonexistent-checker",
            "fos_lab::oracle::Fault::Absent",
            UnknownChecker,
        ),
        ("wrong-checker", CLOSE.checker, WrongChecker),
    ] {
        let invariants = [CLOSE, Invariant { checker, ..RIGHTS }];
        expect(
            case,
            Observations {
                invariants: &invariants,
                ..scaffold()
            },
            Invariants,
            2,
            reason,
        );
    }
}

#[test]
fn duplicate_invariant_cannot_replace_an_omitted_one() {
    expect(
        "duplicate-id",
        Observations {
            invariants: &[CLOSE, CLOSE],
            ..scaffold()
        },
        Invariants,
        2,
        Duplicate,
    );
    expect(
        "missing-id",
        Observations {
            invariants: &[CLOSE],
            ..scaffold()
        },
        Invariants,
        1,
        Missing,
    );
}

#[test]
fn checker_identity_does_not_confer_ownership() {
    let invariants = [
        Invariant {
            owner: RIGHTS.owner,
            ..CLOSE
        },
        RIGHTS,
    ];
    expect(
        "wrong-owner",
        Observations {
            invariants: &invariants,
            ..scaffold()
        },
        Invariants,
        1,
        WrongOwner,
    );
}

#[test]
fn each_due_model_requires_its_own_owner() {
    for index in 0..scaffold().subjects.len() {
        let mut subjects = scaffold().subjects.to_vec();
        subjects[index].1 = None;
        expect(
            subjects[index].0.model,
            Observations {
                subjects: &subjects,
                ..scaffold()
            },
            Subjects,
            index + 1,
            MissingOwner,
        );
    }
}

#[test]
fn subject_identity_includes_task_and_gate() {
    let mut subjects = scaffold().subjects.to_vec();
    subjects[0].0.gate = "G1";
    expect(
        "late-receipt",
        Observations {
            subjects: &subjects,
            ..scaffold()
        },
        Subjects,
        1,
        Unexpected,
    );
    subjects[0].0 = Subject {
        task: M1.task,
        ..M2
    };
    expect(
        "wrong-task",
        Observations {
            subjects: &subjects,
            ..scaffold()
        },
        Subjects,
        1,
        Unexpected,
    );
    subjects.remove(0);
    expect(
        "missing-M2",
        Observations {
            subjects: &subjects,
            ..scaffold()
        },
        Subjects,
        2,
        Missing,
    );
}

#[test]
fn hosted_test_access_is_not_a_production_dependency() {
    let mut edges = scaffold().edges.to_vec();
    edges[3].kind = "normal";
    expect(
        "hosted-runtime",
        Observations {
            edges: &edges,
            ..scaffold()
        },
        Edges,
        4,
        ForbiddenEdge,
    );
}

#[test]
fn reference_is_independent_even_if_a_bad_policy_permits_the_edge() {
    for kind in ["normal", "build", "dev"] {
        let edges = [edge("fos-reference", "fos-seam", kind)];
        let rules = Requirements {
            allowed_edges: &edges,
            ..requirements()
        };
        let rows = Observations {
            edges: &edges,
            ..scaffold()
        };
        assert_eq!(
            check_scaffold(&rules, &rows),
            Err(Finding {
                group: Edges,
                row: 1,
                reason: ForbiddenEdge
            })
        );
    }
}

#[test]
fn empty_or_ambiguous_requirements_never_pass() {
    for (subjects, row) in [(&[][..], 1), (&[(M1, "NUC.02"), (M1, "NUC.02")][..], 2)] {
        let rules = Requirements {
            subjects,
            ..requirements()
        };
        assert_eq!(
            check_scaffold(&rules, &scaffold()),
            Err(Finding {
                group: Subjects,
                row,
                reason: InvalidRequirements
            })
        );
    }
}

mod gov02_tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use crate::registries::{
        CargoEdgeObservation, GateLaneObservation, RegistryGroup, RegistryReason, RegistryTexts,
        UnsafeSite, UnsafeSiteObservation, check_cargo_edges, check_claims_text,
        check_registry_texts, is_allowed_cargo_edge, is_permitted_abi_source, list_unsafe_sites,
        parse_unsafe_sites_tsv, scan_rust_unsafe_sites,
    };
    use crate::toml;

    #[derive(Clone)]
    struct OwnedRegistries {
        invariants: String,
        unsafe_crates: String,
        unsafe_ledger: String,
        proof_manifest: String,
        linux_abi: String,
        linux_observations: String,
        linux_layouts: String,
        linux_constants: String,
        linux_census: String,
    }

    impl OwnedRegistries {
        fn as_texts(&self) -> RegistryTexts<'_> {
            RegistryTexts {
                invariants: &self.invariants,
                unsafe_crates: &self.unsafe_crates,
                unsafe_ledger: &self.unsafe_ledger,
                proof_manifest: &self.proof_manifest,
                linux_abi: &self.linux_abi,
                linux_observations: &self.linux_observations,
                linux_layouts: &self.linux_layouts,
                linux_constants: &self.linux_constants,
                linux_census: &self.linux_census,
            }
        }
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    fn load_live_repo_registries() -> OwnedRegistries {
        let dir = repo_root().join("registries");
        OwnedRegistries {
            invariants: fs::read_to_string(dir.join("invariants.toml")).expect("invariants.toml"),
            unsafe_crates: fs::read_to_string(dir.join("unsafe-crates.toml"))
                .expect("unsafe-crates.toml"),
            unsafe_ledger: fs::read_to_string(dir.join("unsafe_ledger.toml"))
                .expect("unsafe_ledger.toml"),
            proof_manifest: fs::read_to_string(dir.join("proof_manifest.toml"))
                .expect("proof_manifest.toml"),
            linux_abi: fs::read_to_string(dir.join("linux_abi.toml")).expect("linux_abi.toml"),
            linux_observations: fs::read_to_string(dir.join("linux_abi_observations.json"))
                .expect("paired Linux observations"),
            linux_layouts: fs::read_to_string(dir.join("linux_abi_layouts.json"))
                .expect("retained sentinel layouts"),
            linux_constants: fs::read_to_string(dir.join("linux_abi_constants.json"))
                .expect("retained constants"),
            linux_census: fs::read_to_string(dir.join("linux_abi_census.json"))
                .expect("retained full syscall census"),
        }
    }

    /// Host-only synthetic fixture registries (zero unsafe sites) preserving host-only unit gates.
    fn load_repo_registries() -> OwnedRegistries {
        let mut regs = load_live_repo_registries();
        regs.unsafe_ledger = "schema = 1\n".to_owned();
        regs
    }

    fn live_scaffold_edges() -> Vec<CargoEdgeObservation> {
        vec![
            CargoEdgeObservation {
                from: "fos-lab".into(),
                to: "fos-reference".into(),
                kind: "normal".into(),
            },
            CargoEdgeObservation {
                from: "fos-lab".into(),
                to: "fos-seam".into(),
                kind: "normal".into(),
            },
            CargoEdgeObservation {
                from: "fos-seam-hosted".into(),
                to: "fos-lab".into(),
                kind: "dev".into(),
            },
            CargoEdgeObservation {
                from: "fos-seam-hosted".into(),
                to: "fos-seam".into(),
                kind: "normal".into(),
            },
        ]
    }

    #[test]
    fn real_workspace_registries_and_sources_pass_gov02() {
        let root = repo_root();
        let live_regs = load_live_repo_registries();

        // Collect all freestanding UEFI and Frame unsafe sites across both architectures.
        let mut freestanding_sites = Vec::new();
        for (pkg, kind, name, rel) in [
            (
                "fos-boot",
                "bin",
                "fos-boot",
                "crates/frame/fos-boot/src/cfg.rs",
            ),
            (
                "fos-boot",
                "bin",
                "fos-boot",
                "crates/frame/fos-boot/src/main.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/discovery.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/hw.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/hw/component.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/hw/entry.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/hw/spaces.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/lib.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/markers.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/mmu.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/hw/threads.rs",
            ),
            (
                "fos-frame-aarch64",
                "lib",
                "fos_frame_aarch64",
                "crates/frame/fos-frame-aarch64/src/vectors.rs",
            ),
            (
                "fos-frame-sync",
                "lib",
                "fos_frame_sync",
                "crates/frame/fos-frame-sync/src/lib.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/hw.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/hw/component.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/hw/entry.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/hw/spaces.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/idt.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/lib.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/markers.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/paging.rs",
            ),
            (
                "fos-frame-x86_64",
                "lib",
                "fos_frame_x86_64",
                "crates/frame/fos-frame-x86_64/src/hw/threads.rs",
            ),
        ] {
            let src = fs::read_to_string(root.join(rel)).expect("read freestanding source");
            for site in scan_rust_unsafe_sites(&src) {
                freestanding_sites.push(UnsafeSiteObservation {
                    package: pkg.into(),
                    target_kind: kind.into(),
                    target_name: name.into(),
                    path: rel.into(),
                    site,
                });
            }
        }

        let report = check_registry_texts(
            &live_regs.as_texts(),
            &freestanding_sites,
            &live_scaffold_edges(),
        )
        .expect("live workspace + freestanding registries must pass");
        assert_eq!(report.invariants, 57);
        assert_eq!(report.allowlist, 16);
        assert_eq!(report.ledger_sites, 257);
        assert_eq!(report.unsafe_sites, 257);
        assert_eq!(report.models, 22);
        assert_eq!(report.abi_paths, 4);

        // Negative control 1 (fos-aw9zc): an unledgered/dropped ledger row fails closed.
        let cut = live_regs
            .unsafe_ledger
            .rfind("\n[[sites]]")
            .expect("last ledger row");
        let mut dropped_ledger = live_regs.clone();
        dropped_ledger.unsafe_ledger.truncate(cut);
        let err_dropped = check_registry_texts(
            &dropped_ledger.as_texts(),
            &freestanding_sites,
            &live_scaffold_edges(),
        )
        .expect_err("dropped ledger row must fail");
        assert_eq!(err_dropped.group, RegistryGroup::UnsafeLedger);
        assert_eq!(err_dropped.reason, RegistryReason::UnledgeredUnsafeSite);

        // Negative control 2 (fos-aw9zc): an orphan ledger row whose site is absent fails closed.
        let err_orphan = check_registry_texts(
            &live_regs.as_texts(),
            &freestanding_sites[..freestanding_sites.len() - 1],
            &live_scaffold_edges(),
        )
        .expect_err("orphan ledger row must fail");
        assert_eq!(err_orphan.group, RegistryGroup::UnsafeLedger);
        assert_eq!(err_orphan.reason, RegistryReason::StaleLedgerRow);

        // Verify real root-workspace crate source files still contain zero code-level unsafe tokens.
        for rel in [
            "crates/lab/fos-seam/src/lib.rs",
            "crates/lab/fos-reference/src/lib.rs",
            "crates/lab/fos-lab/src/lib.rs",
            "crates/lab/fos-seam-hosted/src/lib.rs",
            "crates/tools/registry-check/src/lib.rs",
            "crates/tools/registry-check/src/toml.rs",
            "crates/tools/registry-check/src/registries.rs",
            "crates/tools/registry-check/src/main.rs",
        ] {
            let src = fs::read_to_string(root.join(rel)).expect("read crate source");
            assert_eq!(
                scan_rust_unsafe_sites(&src),
                [],
                "unexpected unsafe token in {rel}"
            );
        }
    }

    #[test]
    fn wct_rejects_duplicate_id_missing_invariant_ref_and_bad_abi_source() {
        // 1. Duplicate stable ID
        let mut regs = load_repo_registries();
        regs.invariants.push_str(
            "\n[[invariants]]\nid = \"FOS-INV-01\"\nclass = \"safety\"\nowner = \"GOV.02\"\nextended_by = []\nrequired_from = \"G0\"\nchecker = \"registry_check::check_unsafe_boundaries\"\nembedding = \"Static\"\n",
        );
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.row, 58);
        assert_eq!(err.key, "FOS-INV-01");
        assert_eq!(err.reason, RegistryReason::DuplicateId);

        // 2. Removed referenced invariant (FOS-INV-04 referenced by M1)
        let mut regs = load_repo_registries();
        let needle = "[[invariants]]\nid = \"FOS-INV-04\"";
        let start = regs.invariants.find(needle).expect("FOS-INV-04 block");
        let rest = &regs.invariants[start + needle.len()..];
        let cut = match rest.find("\n[[invariants]]") {
            Some(off) => format!("{}{}", &regs.invariants[..start], &rest[off + 1..]),
            None => regs.invariants[..start].to_owned(),
        };
        assert_ne!(cut, regs.invariants);
        regs.invariants = cut;
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::ProofManifest);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "M1:FOS-INV-04");
        assert_eq!(err.reason, RegistryReason::MissingInvariantRef);

        // 3. Omitted ABI source and unsupported Linux kernel source (preserving permitted control)
        let mut regs = load_repo_registries();
        let orig_abi = regs.linux_abi.clone();
        regs.linux_abi = orig_abi.replace(
            "aarch64 = \"crates/tools/registry-check/tests/graft.rs#proc_limits\"\n",
            "",
        );
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::LinuxAbi);
        assert_eq!(err.key, "limits:aarch64");
        assert_eq!(err.reason, RegistryReason::MissingAbiSource);

        regs.linux_abi = orig_abi.replace(
            "aarch64 = \"crates/tools/registry-check/tests/graft.rs#proc_statm\"",
            "aarch64 = \"linux/include/uapi/asm-generic/unistd.h\"",
        );
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::LinuxAbi);
        assert_eq!(err.key, "statm:aarch64");
        assert_eq!(err.reason, RegistryReason::UnsupportedAbiSource);
        assert!(is_permitted_abi_source(
            "crates/tools/registry-check/tests/graft.rs#proc_statm"
        ));
        assert!(is_permitted_abi_source(
            "https://man7.org/linux/man-pages/man2/openat.2.html"
        ));
        assert!(!is_permitted_abi_source(
            "linux/arch/x86/entry/syscalls/syscall_64.tbl"
        ));
    }

    #[test]
    fn graft_rejects_wrong_isa_missing_dispatch_facts_and_promoted_refusals() {
        let mut regs = load_repo_registries();
        let live = regs.linux_abi.clone();
        // Synthetic numbers exercise the two number spaces independently.
        let sample = r#"
[[syscalls]]
name = "fixture"
tier = 0
status = "implemented"
handler = "fixture::read"
x86_64_source = "probe:fixture-x86_64"
x86_64_probe = "probe:read-x86_64"
x86_64_nr = 90001
aarch64_source = "probe:fixture-aarch64"
aarch64_probe = "probe:read-aarch64"
aarch64_nr = 90002

[[syscalls]]
name = "other"
status = "absent"
x86_64_source = "probe:other-x86_64"
x86_64_nr = 90002
aarch64_source = "probe:other-aarch64"
"#;
        let baseline = live + sample;
        let edges = live_scaffold_edges();
        // The sourced numbers are valid in their own ISA spaces. Making a
        // support claim additionally needs guest execution on the same tree.
        regs.linux_abi = baseline.replacen(
            "tier = 0\nstatus = \"implemented\"",
            "status = \"absent\"",
            1,
        );
        assert_ne!(regs.linux_abi, baseline);
        check_registry_texts(&regs.as_texts(), &[], &edges).expect("sourced per-ISA facts");
        for status in ["implemented", "partial"] {
            regs.linux_abi = baseline.replacen(
                "status = \"implemented\"",
                &format!("status = \"{status}\""),
                1,
            );
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(err.group, RegistryGroup::LinuxAbi, "{status}");
            assert_eq!(err.row, 380);
            assert_eq!(err.key, "syscalls");
            assert_eq!(err.reason, RegistryReason::MissingGateResult, "{status}");
        }
        use RegistryReason::{DuplicateId, ParseError, UnsupportedAbiSource, UnsupportedSchema};
        for (from, to, reason) in [
            ("refused:ENOENT", "supported", ParseError),
            (
                "[paths.status]",
                "[paths.status]\naarch64_offset = 1",
                UnsupportedSchema,
            ),
            ("aarch64_value = 1", "aarch64_value = true", ParseError),
            (
                "probe:read-x86_64",
                "probe:graft-v1-x86_64",
                UnsupportedAbiSource,
            ),
            ("aarch64_nr = 172", "", UnsupportedAbiSource),
            (
                "x86_64_nr = 0\n",
                "x86_64_nr = 90003\n",
                UnsupportedAbiSource,
            ),
            (
                "name = \"read\"",
                "name = \"unobserved\"",
                UnsupportedAbiSource,
            ),
            (
                "probe:graft-v1-aarch64",
                "probe:other-aarch64",
                UnsupportedAbiSource,
            ),
            ("aarch64_nr = 90002", "", ParseError),
            ("x86_64_nr = 90002", "x86_64_nr = 90001", DuplicateId),
            (
                "status = \"absent\"",
                "status = \"absent\"\ntier = 0",
                ParseError,
            ),
            ("handler = \"fixture::read\"", "", ParseError),
            (
                "aarch64_probe = \"probe:read-aarch64\"",
                "",
                UnsupportedAbiSource,
            ),
            ("read-aarch64", "read-x86_64", UnsupportedAbiSource),
            (
                "sentinel-v1-x86_64",
                "sentinel-v1-aarch64",
                UnsupportedAbiSource,
            ),
            ("aarch64_offset = 48", "aarch64_offset = 128", ParseError),
        ] {
            regs.linux_abi = baseline.replacen(from, to, 1);
            assert_ne!(regs.linux_abi, baseline, "mutation missed {from}");
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(err.group, RegistryGroup::LinuxAbi, "{from}");
            assert_eq!(err.reason, reason, "{from}");
        }
        regs.linux_abi = baseline;
        regs.linux_observations = regs
            .linux_observations
            .replacen("\"getpid\"", "\"getppid\"", 1);
        let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(err.group, RegistryGroup::LinuxAbi);
        assert_eq!(err.key, "reference");
        assert_eq!(err.reason, ParseError);
    }

    #[test]
    fn g0_registry_rejects_changed_bindings_and_undeclared_facts() {
        for (old, new, expected) in [
            ("NUC.01", "NUC.02", RegistryReason::WrongOwner),
            (
                "Fault::Rights",
                "Fault::Expired",
                RegistryReason::UnknownChecker,
            ),
            (
                "Fault::Rights",
                "Fault::Authority",
                RegistryReason::WrongChecker,
            ),
            ("Simulated", "Native", RegistryReason::EmbeddingMismatch),
            ("G0", "G1", RegistryReason::InvalidStage),
        ] {
            let mut regs = load_repo_registries();
            regs.invariants = regs
                .invariants
                .replacen(&format!("{old}\""), &format!("{new}\""), 1);
            let err =
                check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
            assert_eq!(
                (err.group, err.reason),
                (RegistryGroup::Invariants, expected)
            );
        }
        for source in [
            "probe:Linux/include/file",
            "man:open\n",
            "probe:fake\\path",
            "crates/tools/registry-check/tests/graft.rs#unknown",
            "probe:kernel.org",
            "probe:uapi/asm-generic/unistd.h",
            "man:foo/%2e%2e/bar",
            "probe:syscall_64.tbl",
        ] {
            assert!(!is_permitted_abi_source(source), "{source}");
        }
        let mut regs = load_repo_registries();
        regs.linux_abi.push_str(
            "\n[[flags]]\ngroup = \"test\"\nname = \"one\"\nx86_64_source = \"posix:test\"\n",
        );
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.key, "flags:aarch64");
        assert_eq!(err.reason, RegistryReason::MissingAbiSource);
        regs.linux_abi.push_str(
            "aarch64_source = \"probe:flag-aarch64\"\nx86_64_value = 1\naarch64_value = 1\n",
        );
        check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).expect("sourced flag");
        // Wave 11: [[flags]] group = "syscalls" collision and fabricated absent-group value fail closed.
        let mut flag_collision = load_repo_registries();
        flag_collision.linux_abi.push_str(
            "\n[[flags]]\ngroup = \"syscalls\"\nname = \"fake\"\nx86_64_value = 1\nx86_64_source = \"posix:test\"\naarch64_value = 1\naarch64_source = \"posix:test\"\n",
        );
        assert_eq!(
            check_registry_texts(&flag_collision.as_texts(), &[], &live_scaffold_edges())
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
        let mut absent_val = load_repo_registries();
        absent_val.linux_abi = absent_val.linux_abi.replacen(
            "group = \"arch_prctl\"\n",
            "group = \"arch_prctl\"\naarch64_value = 1\n",
            1,
        );
        assert_eq!(
            check_registry_texts(&absent_val.as_texts(), &[], &live_scaffold_edges())
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
        regs.linux_abi
            .push_str("\n[[unknown]]\nname = \"unreviewed\"\n");
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.reason, RegistryReason::UnsupportedSchema);
    }

    /// fos-ufh86: layout and constant rows trace to their own ISA's retained observation.
    #[test]
    fn layouts_and_constants_trace_to_their_own_isa_observation() {
        use RegistryReason::{MissingAbiSource, ParseError, UnsupportedAbiSource};
        let edges = live_scaffold_edges();
        let live = load_repo_registries();
        check_registry_texts(&live.as_texts(), &[], &edges).expect("traced layouts and constants");
        let gid = live
            .linux_abi
            .find("[[layouts]]\nname = \"stat\"\nfield = \"st_gid\"")
            .expect("st_gid row");
        let gid_end = gid + live.linux_abi[gid + 1..].find("[[").expect("next row") + 1;
        let without_gid = format!("{}{}", &live.linux_abi[..gid], &live.linux_abi[gid_end..]);
        let first = live
            .linux_abi
            .find("x86_64_source = \"probe:constants-v1-x86_64\"")
            .expect("first constant row");
        let manual = "x86_64_source = \"https://man7.org/linux/man-pages/man3/errno.3.html\"";
        let unsourced = format!(
            "{}{manual}{}",
            &live.linux_abi[..first],
            &live.linux_abi[first + "x86_64_source = \"probe:constants-v1-x86_64\"".len()..]
        );
        let registry_cases = [
            // The other ISA's st_mode offset, admissible as a shape, is not this ISA's observation.
            (
                live.linux_abi
                    .replacen("aarch64_offset = 16\n", "aarch64_offset = 24\n", 1),
                "stat.st_mode:aarch64",
                UnsupportedAbiSource,
            ),
            (
                live.linux_abi.replacen(
                    "probe:sentinel-v1-aarch64",
                    "probe:sentinel-v2-aarch64",
                    1,
                ),
                "stat.st_size:aarch64",
                UnsupportedAbiSource,
            ),
            (without_gid, "stat.st_gid:x86_64", MissingAbiSource),
            // One Arm-only number (an unassigned slot so duplicate-number check does not mask source check).
            (
                live.linux_abi
                    .replacen("aarch64_nr = 93\n", "aarch64_nr = 499\n", 1),
                "syscalls.exit:aarch64",
                UnsupportedAbiSource,
            ),
            (
                live.linux_abi.replacen(
                    "probe:constants-v1-aarch64",
                    "probe:constants-v2-aarch64",
                    1,
                ),
                "errno.EPERM:aarch64",
                UnsupportedAbiSource,
            ),
            (unsourced, "errno.EPERM:x86_64", MissingAbiSource),
        ];
        for (text, key, reason) in registry_cases {
            let mut regs = live.clone();
            assert_ne!(text, regs.linux_abi, "mutation missed {key}");
            regs.linux_abi = text;
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(
                (err.group, err.key.as_str(), err.reason),
                (RegistryGroup::LinuxAbi, key, reason)
            );
        }
        let last = |text: &str, from: &str, to: &str| {
            let at = text.rfind(from).expect("observed value");
            format!("{}{to}{}", &text[..at], &text[at + from.len()..])
        };
        let st_mode = "\"st_mode\": {\n            \"offset\": 16,";
        let aarch64_start = live
            .linux_layouts
            .find("\n  \"aarch64\": {")
            .expect("aarch64 section");
        // Change only stat, including the two libraries' compiler witnesses.
        // The second member of a timer can legitimately have this offset too.
        let rest = &live.linux_layouts[aarch64_start..];
        let end = rest.find("\n      \"epoll_event\": {").expect("after stat");
        assert_eq!(rest[..end].matches("\"offset\": 16,").count(), 5);
        let consistent_aarch64_shift = format!(
            "{}{}{}",
            &live.linux_layouts[..aarch64_start],
            rest[..end].replace("\"offset\": 16,", "\"offset\": 24,"),
            &rest[end..],
        );
        let probe_c_at = live
            .linux_layouts
            .rfind("\"probe_c_sha256\": \"")
            .expect("probe_c_sha256")
            + 19;
        let mismatched_probe_c = format!(
            "{}{}{}",
            &live.linux_layouts[..probe_c_at],
            "0".repeat(64),
            &live.linux_layouts[probe_c_at + 64..]
        );
        let layout_cases = [
            // Consistent shift across musl, glibc, gcc, clang, and canonical layout still fails against linux_abi.toml.
            (
                consistent_aarch64_shift,
                "stat.st_mode:aarch64",
                UnsupportedAbiSource,
            ),
            // Disagreement between canonical layout and cross_checks blocks admission.
            (
                last(&live.linux_layouts, st_mode, &st_mode.replace("16", "24")),
                "layout_reference",
                ParseError,
            ),
            // Disagreement between compilers / libraries (one cross_check offset shifted) blocks admission.
            (
                live.linux_layouts
                    .replacen("\"offset\": 16,", "\"offset\": 24,", 1),
                "layout_reference",
                ParseError,
            ),
            (
                last(&live.linux_layouts, st_mode, &st_mode.replace("16", "17")),
                "layout_reference",
                ParseError,
            ),
            (
                live.linux_layouts.replacen(
                    "\"byte_identical\": true",
                    "\"byte_identical\": false",
                    1,
                ),
                "layout_reference",
                ParseError,
            ),
            (
                live.linux_layouts.replacen("\"fstat\"", "\"lstat\"", 1),
                "layout_reference",
                ParseError,
            ),
            (
                live.linux_layouts.replacen("\"glibc\"", "\"dietlibc\"", 1),
                "layout_reference",
                ParseError,
            ),
            (
                live.linux_layouts.replacen("\"clang\"", "\"tcc\"", 1),
                "layout_reference",
                ParseError,
            ),
            // fos-zfp6a: changed utsname field width and changed iovec stride block admission.
            (
                last(&live.linux_layouts, "\"span\": 65", "\"span\": 64"),
                "layout_reference",
                ParseError,
            ),
            (
                last(
                    &live.linux_layouts,
                    "\"iovec\": {\n        \"stride\": 16,",
                    "\"iovec\": {\n        \"stride\": 24,",
                ),
                "iovec.iov_base:aarch64",
                UnsupportedAbiSource,
            ),
            (
                last(
                    &live.linux_layouts,
                    "\"iovec\": {\n        \"stride\": 16,",
                    "\"iovec\": {\n        \"stride\": 20,",
                ),
                "layout_reference",
                ParseError,
            ),
            (mismatched_probe_c, "layout_reference", ParseError),
            (
                live.linux_layouts
                    .replacen("\"pselect6\": ", "\"other\": ", 1),
                "layout_reference",
                ParseError,
            ),
            (
                live.linux_layouts.replacen(
                    "probe:sentinel-v1-aarch64",
                    "probe:sentinel-v1-x86_64",
                    1,
                ),
                "layout_reference",
                ParseError,
            ),
            (String::new(), "layout_reference", ParseError),
        ];
        for (text, key, reason) in layout_cases {
            let mut regs = live.clone();
            regs.linux_layouts = text;
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!((err.key.as_str(), err.reason), (key, reason), "layouts");
        }
        // Each shared layout is bound twice. Alter the TOML while retaining the
        // observation, then alter an individual compiler's raw measurement.
        for name in [
            "pollfd",
            "timespec",
            "itimerspec",
            "timeval",
            "itimerval",
            "kernel_sigset",
            "pselect6_sigarg",
            "counter",
            "fdset_word",
            "rlimit64",
            "cap_header",
            "cap_data_legacy",
            "cap_data",
            "timezone",
            "robust_list_head",
            "sockaddr_un",
            "kernel_termios",
            "winsize",
        ] {
            let row = format!("[[layouts]]\nname = \"{name}\"\nfield = \"");
            let start = live.linux_abi.find(&row).expect("shared layout") + row.len();
            let field = live.linux_abi[start..].split('"').next().expect("field");
            for arch in ["x86_64", "aarch64"] {
                // Shift each field separately. Then double the stride of *all*
                // fields together so the record is aligned and self-consistent.
                // Both changes must reach the provenance check.
                let mut doubled = live.clone();
                for (index, _) in live.linux_abi.rmatch_indices(&row) {
                    let at = index + row.len();
                    let rest = &live.linux_abi[at..];
                    let key = rest.split('"').next().expect("field");
                    let property = |name: &str| {
                        let label = format!("{arch}_{name} = ");
                        let start = rest.find(&label).expect("property") + label.len();
                        let end = start + rest[start..].find('\n').expect("end of integer");
                        let value: u64 = rest[start..end].parse().expect("integer");
                        (at + start..at + end, value)
                    };
                    let (range, stride) = property("stride");
                    doubled
                        .linux_abi
                        .replace_range(range, &(stride * 2).to_string());
                    let (range, offset) = property("offset");
                    let mut regs = live.clone();
                    regs.linux_abi
                        .replace_range(range, &(offset + 1).to_string());
                    let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
                    assert_eq!(err.key, format!("{name}.{key}:{arch}"), "offset");
                    assert_eq!(err.reason, UnsupportedAbiSource);
                }
                let err = check_registry_texts(&doubled.as_texts(), &[], &edges).unwrap_err();
                assert_eq!(err.key, format!("{name}.{field}:{arch}"), "stride");
                assert_eq!(err.reason, UnsupportedAbiSource);
            }
            let mut regs = live.clone();
            let prefix = format!("\"{name}\": [");
            let at = regs.linux_layouts.rfind(&prefix).expect("compiler row") + prefix.len();
            let digit = regs.linux_layouts[at..]
                .find(|c: char| c.is_ascii_digit())
                .expect("compiler stride");
            regs.linux_layouts.insert(at + digit, '1');
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(
                (err.key.as_str(), err.reason),
                ("layout_reference", ParseError),
                "{name}"
            );
        }
        for arch in ["aarch64", "x86_64"] {
            let mut regs = live.clone();
            let key = format!("{arch}_console = \"");
            let at = regs.linux_abi.rfind(&key).expect("controls") + key.len();
            let byte = &regs.linux_abi[at..at + 2];
            let changed = if byte == "ff" { "00" } else { "ff" };
            regs.linux_abi.replace_range(at..at + 2, changed);
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(err.key, format!("kernel_termios.control_bytes:{arch}"));
            assert_eq!(err.reason, UnsupportedAbiSource);
        }
        for (prefix, extra) in [
            ("\"console\": [", "256, "),
            ("\"console\": \"", "00"),
            ("\"console\": \"", "X"),
        ] {
            let mut regs = live.clone();
            let at = regs.linux_layouts.rfind(prefix).expect("console") + prefix.len();
            regs.linux_layouts.insert_str(at, extra);
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(
                (err.key.as_str(), err.reason),
                ("layout_reference", ParseError)
            );
        }
        let digest = live
            .linux_constants
            .find("\"observer_sha256\": \"")
            .expect("digest")
            + 20;
        let scanner = live
            .linux_constants
            .split_once("\"scanner_sha256\": \"")
            .expect("scanner digest")
            .1;
        let (before, value) = live
            .linux_constants
            .rsplit_once("\"DT_SOCK\": ")
            .expect("socket file type");
        let rest = value.trim_start_matches(|c: char| c.is_ascii_digit());
        let (field, value) = live
            .linux_constants
            .rsplit_once("\"SOCK_TYPE_MASK\": ")
            .expect("socket type field");
        let after = value.trim_start_matches(|c: char| c.is_ascii_digit());
        let constant_cases = [
            format!("{before}\"DT_SOCK\": 0{rest}"),
            format!("{before}\"DT_SOCK\": 256{rest}"),
            format!("{field}\"SOCK_TYPE_MASK\": 0{after}"),
            format!("{field}\"SOCK_TYPE_MASK\": 14{after}"),
            last(&live.linux_constants, "\"SHUT_RD\":", "\"SHUT_OTHER\":"),
            last(&live.linux_constants, "\"SHUT_WR\": 1,", "\"SHUT_WR\": 0,"),
            last(&live.linux_constants, "\"SHUT_WR\": 1,", "\"SHUT_WR\": -1,"),
            last(
                &live.linux_constants,
                "\"SHUT_WR\": 1,",
                "\"SHUT_WR\": 2147483648,",
            ),
            last(
                &live.linux_constants,
                "\"SHUT_WR\": 1,",
                "\"SHUT_WR\": true,",
            ),
            live.linux_constants
                .replace(&scanner[..64], &"0".repeat(64)),
            last(&live.linux_constants, "\"POLLIN\": 1,", "\"POLLIN\": 3,"),
            last(&live.linux_constants, "\"EPERM\": 1,", "\"EPERM\": 2,"),
            format!(
                "{}{}{}",
                &live.linux_constants[..digest],
                "0".repeat(64),
                &live.linux_constants[digest + 64..]
            ),
            live.linux_constants.replacen("\"errno\"", "\"errno2\"", 1),
        ];
        for text in constant_cases {
            let mut regs = live.clone();
            assert_ne!(text, regs.linux_constants);
            regs.linux_constants = text;
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(
                (err.key.as_str(), err.reason),
                ("constant_reference", ParseError)
            );
        }
        // A valid but different int is a mismatch on just the observed
        // architecture. The other ISA's matching row cannot vouch for it.
        let mut shifted = live.clone();
        shifted.linux_constants = last(&live.linux_constants, "\"SHUT_WR\": 1,", "\"SHUT_WR\": 3,");
        let err = check_registry_texts(&shifted.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.key.as_str(), err.reason),
            ("shutdown.SHUT_WR:aarch64", UnsupportedAbiSource)
        );

        // A consistent change to both the observation and the row is the only way to move a value.
        let mut regs = live.clone();
        // No error has this number, so only its own row disagrees.
        regs.linux_constants = last(&live.linux_constants, "\"EPERM\": 1,", "\"EPERM\": 4000,");
        let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.key.as_str(), err.reason),
            ("errno.EPERM:aarch64", UnsupportedAbiSource)
        );
        let eperm = regs
            .linux_abi
            .find("aarch64_value = 1\naarch64_source = \"probe:constants-v1-aarch64\"")
            .expect("EPERM aarch64 value");
        regs.linux_abi.replace_range(
            eperm..eperm + "aarch64_value = 1".len(),
            "aarch64_value = 4000",
        );
        check_registry_texts(&regs.as_texts(), &[], &edges)
            .expect("consistent observation and row");

        // fos-sa9y: full per-ISA census, Tier 4 refusal policy, and argument-kind controls.
        let mut bad_census_nr = live.clone();
        bad_census_nr.linux_abi = bad_census_nr.linux_abi.replacen(
            "name = \"bpf\"\ntier = 4\nstatus = \"refused\"\nrefusal_errno = \"EPERM\"\ngroup = \"refused_by_design\"\ntarget_tier = 4\nargs = [\"Cmd\", \"Ptr\", \"Size\"]\nx86_64_nr = 321\nx86_64_source = \"probe:census-v1-x86_64\"\naarch64_nr = 280\n",
            "name = \"bpf\"\ntier = 4\nstatus = \"refused\"\nrefusal_errno = \"EPERM\"\ngroup = \"refused_by_design\"\ntarget_tier = 4\nargs = [\"Cmd\", \"Ptr\", \"Size\"]\nx86_64_nr = 321\nx86_64_source = \"probe:census-v1-x86_64\"\naarch64_nr = 498\n",
            1,
        );
        assert_ne!(bad_census_nr.linux_abi, live.linux_abi);
        let err = check_registry_texts(&bad_census_nr.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.group, err.key.as_str(), err.reason),
            (
                RegistryGroup::LinuxAbi,
                "syscalls.bpf:aarch64",
                UnsupportedAbiSource
            )
        );
        // Deleting one Arm-present census syscall fails with MissingAbiSource.
        let bpf_pos = live
            .linux_abi
            .find("[[syscalls]]\nname = \"bpf\"\n")
            .expect("bpf row");
        let bpf_end = bpf_pos + live.linux_abi[bpf_pos + 1..].find("[[").expect("next row") + 1;
        let mut dropped_bpf = live.clone();
        dropped_bpf.linux_abi = format!(
            "{}{}",
            &live.linux_abi[..bpf_pos],
            &live.linux_abi[bpf_end..]
        );
        let err = check_registry_texts(&dropped_bpf.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.group, err.key.as_str(), err.reason),
            (
                RegistryGroup::LinuxAbi,
                "syscalls.bpf:x86_64",
                MissingAbiSource
            )
        );
        // Invalid ArgKind or >6 args fails with ParseError.
        let mut bad_arg = live.clone();
        bad_arg.linux_abi = bad_arg.linux_abi.replacen(
            "args = [\"Cmd\", \"Ptr\", \"Size\"]",
            "args = [\"BogusArg\"]",
            1,
        );
        assert_ne!(bad_arg.linux_abi, live.linux_abi);
        let err = check_registry_texts(&bad_arg.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.group, err.reason),
            (RegistryGroup::LinuxAbi, ParseError)
        );
        // fos-nv14d: Landlock filesystem access right missing, duplicate, wrong-group,
        // wrong-architecture, and changed-value negative controls.
        let ll_read_pos = live
            .linux_abi
            .find("[[flags]]\ngroup = \"landlock_access_fs\"\nname = \"LANDLOCK_ACCESS_FS_READ_FILE\"\n")
            .expect("LANDLOCK_ACCESS_FS_READ_FILE row");
        let ll_read_end = ll_read_pos
            + live.linux_abi[ll_read_pos + 1..]
                .find("[[")
                .expect("next row after LANDLOCK_ACCESS_FS_READ_FILE")
            + 1;
        let ll_read_row = &live.linux_abi[ll_read_pos..ll_read_end];
        let without_ll_read = format!(
            "{}{}",
            &live.linux_abi[..ll_read_pos],
            &live.linux_abi[ll_read_end..]
        );
        let dup_ll_read = format!("{}{ll_read_row}", live.linux_abi);
        let wrong_group_ll = live.linux_abi.replacen(
            "group = \"landlock_access_fs\"\nname = \"LANDLOCK_ACCESS_FS_READ_FILE\"",
            "group = \"landlock_flag\"\nname = \"LANDLOCK_ACCESS_FS_READ_FILE\"",
            1,
        );
        let wrong_arch_ll = live.linux_abi.replacen(
            ll_read_row,
            &ll_read_row.replacen(
                "aarch64_source = \"probe:constants-v1-aarch64\"",
                "aarch64_source = \"probe:constants-v1-x86_64\"",
                1,
            ),
            1,
        );
        let changed_val_ll = live.linux_abi.replacen(
            ll_read_row,
            &ll_read_row.replacen("x86_64_value = 4\n", "x86_64_value = 6\n", 1),
            1,
        );
        for (text, key, reason) in [
            (
                without_ll_read,
                "landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE:x86_64",
                MissingAbiSource,
            ),
            (dup_ll_read, "flags", RegistryReason::DuplicateId),
            (
                wrong_group_ll,
                "landlock_flag.LANDLOCK_ACCESS_FS_READ_FILE:x86_64",
                UnsupportedAbiSource,
            ),
            (wrong_arch_ll, "flags:aarch64", UnsupportedAbiSource),
            (
                changed_val_ll,
                "landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE:x86_64",
                UnsupportedAbiSource,
            ),
        ] {
            let mut regs = live.clone();
            assert_ne!(text, regs.linux_abi, "landlock mutation missed {key}");
            regs.linux_abi = text;
            let err = check_registry_texts(&regs.as_texts(), &[], &edges).unwrap_err();
            assert_eq!(
                (err.group, err.key.as_str(), err.reason),
                (RegistryGroup::LinuxAbi, key, reason)
            );
        }
        let mut bad_ll_json = live.clone();
        bad_ll_json.linux_constants = last(
            &live.linux_constants,
            "\"LANDLOCK_ACCESS_FS_READ_FILE\": 4,",
            "\"LANDLOCK_ACCESS_FS_READ_FILE\": 3,",
        );
        let err = check_registry_texts(&bad_ll_json.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.group, err.key.as_str(), err.reason),
            (RegistryGroup::LinuxAbi, "constant_reference", ParseError)
        );
        // Corrupted census JSON fails closed on census_reference.
        let mut bad_census_json = live.clone();
        bad_census_json.linux_census =
            bad_census_json
                .linux_census
                .replacen("\"scan_limit\": 512,", "\"scan_limit\": 64,", 1);
        let err = check_registry_texts(&bad_census_json.as_texts(), &[], &edges).unwrap_err();
        assert_eq!(
            (err.group, err.key.as_str(), err.reason),
            (RegistryGroup::LinuxAbi, "census_reference", ParseError)
        );
    }

    #[test]
    fn fn3_enforces_exact_target_allowlist_and_per_site_ledger() {
        let mut regs = load_repo_registries();
        regs.unsafe_ledger.push_str(
            r#"
[[sites]]
id = "SITE-MM-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "fos_frame_mm"
path = "crates/frame/fos-frame-mm/src/lib.rs"
item = "FrameTable::set"
invariant = "FOS-INV-01"
safety_invariant = "Caller holds exclusive FrameTable lock"
evidence = "unit:frame_mm_bounds"
fallback = "none"
no_claim = "No hardware TLB timing claim"
"#,
        );

        let good_site = UnsafeSiteObservation {
            package: "fos-frame-mm".into(),
            target_kind: "lib".into(),
            target_name: "fos_frame_mm".into(),
            path: "crates/frame/fos-frame-mm/src/lib.rs".into(),
            site: UnsafeSite {
                line: 42,
                id: Some("SITE-MM-001".into()),
                item: "FrameTable::set".into(),
            },
        };
        // Positive control: declared admitted boundary passes.
        let report = check_registry_texts(
            &regs.as_texts(),
            std::slice::from_ref(&good_site),
            &live_scaffold_edges(),
        )
        .expect("admitted ledgered site passes");
        assert_eq!(report.ledger_sites, 1);
        assert_eq!(report.unsafe_sites, 1);

        // Stale ledger row (no observed site matching SITE-MM-001) fails.
        let err = check_registry_texts(&regs.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::UnsafeLedger);
        assert_eq!(err.key, "SITE-MM-001");
        assert_eq!(err.reason, RegistryReason::StaleLedgerRow);

        // Disallowed safe facade sharing prefix/directory (fos-frame-api) fails.
        let facade_site = UnsafeSiteObservation {
            package: "fos-frame-api".into(),
            target_kind: "lib".into(),
            target_name: "fos_frame_api".into(),
            path: "crates/frame/fos-frame-api/src/lib.rs".into(),
            site: good_site.site.clone(),
        };
        let err = check_registry_texts(&regs.as_texts(), &[facade_site], &live_scaffold_edges())
            .unwrap_err();
        assert_eq!(err.group, RegistryGroup::Targets);
        assert_eq!(err.key, "fos-frame-api/lib/fos_frame_api");
        assert_eq!(err.reason, RegistryReason::DisallowedUnsafeTarget);

        // The line is only for messages, so a moved line changes nothing.
        let mut lower = good_site.clone();
        lower.site.line += 100;
        assert_eq!(
            check_registry_texts(&regs.as_texts(), &[lower], &live_scaffold_edges()),
            Ok(report)
        );

        // A second site in the admitted crate fails, each time with its own reason.
        let path = "crates/frame/fos-frame-mm/src/lib.rs";
        let second = |id: Option<&str>| {
            let mut site = good_site.clone();
            site.site.line = 99;
            site.site.id = id.map(str::to_owned);
            [good_site.clone(), site]
        };
        let refusal = |sites: &[UnsafeSiteObservation]| {
            check_registry_texts(&regs.as_texts(), sites, &live_scaffold_edges())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refusal(&second(None)),
            format!("group=UnsafeLedger row=2 key={path}:99 reason=MissingSiteId")
        );
        assert_eq!(
            refusal(&second(Some("SITE-MM-001"))),
            format!("group=UnsafeLedger row=2 key=SITE-MM-001:{path}:99 reason=DuplicateId")
        );
        assert_eq!(
            refusal(&second(Some("SITE-MM-002"))),
            format!("group=UnsafeLedger row=2 key=SITE-MM-002:{path} reason=UnledgeredUnsafeSite")
        );

        // A site that moved to another function or file keeps its id, not its argument.
        let mut other_function = good_site.clone();
        other_function.site.item = "FrameTable::clear".into();
        assert_eq!(
            refusal(&[other_function]),
            "group=UnsafeLedger row=1 key=SITE-MM-001:FrameTable::clear reason=MovedUnsafeSite"
        );
        let mut other_file = good_site.clone();
        other_file.path = "crates/frame/fos-frame-mm/src/table.rs".into();
        assert_eq!(
            refusal(&[other_file]),
            "group=UnsafeLedger row=1 key=SITE-MM-001:crates/frame/fos-frame-mm/src/table.rs reason=MovedUnsafeSite"
        );
        // Another target may have unsafe code too, and may build the same file.
        let mut other_target = good_site.clone();
        other_target.package = "fos-frame-sync".into();
        other_target.target_name = "fos_frame_sync".into();
        assert_eq!(
            refusal(&[other_target]),
            format!("group=UnsafeLedger row=1 key=SITE-MM-001:{path} reason=MovedUnsafeSite")
        );

        // A row from before the ids is refused, even with everything new in it.
        let mut with_line = regs.clone();
        with_line.unsafe_ledger.push_str("line = 42\n");
        assert_eq!(
            check_registry_texts(
                &with_line.as_texts(),
                std::slice::from_ref(&good_site),
                &live_scaffold_edges()
            )
            .unwrap_err()
            .to_string(),
            "group=UnsafeLedger row=1 key=SITE-MM-001:line reason=UnsupportedSchema"
        );

        // The list names every fault at once, where the check stops at the first.
        let [good, unnamed] = second(None);
        let [_, copy] = second(Some("SITE-MM-001"));
        assert_eq!(
            list_unsafe_sites(&regs.unsafe_ledger, &[good, unnamed, copy]),
            Ok((
                vec![
                    format!("{path}:42 SITE-MM-001 FrameTable::set ok"),
                    format!("{path}:99 - FrameTable::set MissingSiteId"),
                    format!("{path}:99 SITE-MM-001 FrameTable::set DuplicateId"),
                ],
                2
            ))
        );
        assert_eq!(
            list_unsafe_sites(&regs.unsafe_ledger, &[]),
            Ok((
                vec![format!("{path} SITE-MM-001 FrameTable::set StaleLedgerRow")],
                1
            ))
        );
        // The first row with an id counts, and the second is the wrong one.
        let row = regs.unsafe_ledger.split("[[sites]]").nth(1).unwrap();
        let second_row = row.replace("FrameTable::set", "FrameTable::get") + "line = 42\n";
        assert_eq!(
            list_unsafe_sites(
                &format!("schema = 1\n[[sites]]{row}[[sites]]{second_row}"),
                std::slice::from_ref(&good_site)
            ),
            Ok((
                vec![
                    format!("{path} SITE-MM-001 FrameTable::get UnsupportedSchema"),
                    format!("{path} SITE-MM-001 FrameTable::get DuplicateId"),
                    format!("{path}:42 SITE-MM-001 FrameTable::set ok"),
                ],
                2
            ))
        );

        // The file of sites has `-` for a site without an id.
        let row = format!("fos-frame-mm\tlib\tfos_frame_mm\t{path}");
        let text =
            format!("{row}\t42\tSITE-MM-001\tFrameTable::set\n\n{row}\t99\t-\tFrameTable::set\n");
        assert_eq!(parse_unsafe_sites_tsv(&text), Ok(second(None).to_vec()));
        for wrong in [
            format!("{row}\t42"),
            format!("{row}\t42\t-\ta\tb"),
            format!("{row}\tx\t-\ta"),
            format!("{row}\t0\t-\ta"),
            format!("{row}\t42\t\ta"),
        ] {
            assert!(parse_unsafe_sites_tsv(&wrong).is_err(), "{wrong}");
        }
        // Wave 11: unsafe_ledger path traversal & extra smuggled key fail closed.
        let mut bad_path = regs.clone();
        bad_path.unsafe_ledger = bad_path.unsafe_ledger.replace(path, "../escape.rs");
        assert_eq!(
            check_registry_texts(&bad_path.as_texts(), &[], &live_scaffold_edges())
                .unwrap_err()
                .reason,
            RegistryReason::IncompleteLedgerRow
        );
        let mut extra_key = regs.clone();
        extra_key.unsafe_ledger.push_str("extra = \"smuggled\"\n");
        assert_eq!(
            check_registry_texts(
                &extra_key.as_texts(),
                std::slice::from_ref(&good_site),
                &live_scaffold_edges()
            )
            .unwrap_err()
            .reason,
            RegistryReason::UnsupportedSchema
        );

        // Second target (bin) in an admitted crate expanding to an unlisted unsafe site fails.
        let second_target = UnsafeSiteObservation {
            package: "fos-frame-mm".into(),
            target_kind: "bin".into(),
            target_name: "helper".into(),
            path: "crates/frame/fos-frame-mm/src/bin/helper.rs".into(),
            site: good_site.site.clone(),
        };
        let err = check_registry_texts(
            &regs.as_texts(),
            &[good_site, second_target],
            &live_scaffold_edges(),
        )
        .unwrap_err();
        assert_eq!(err.group, RegistryGroup::Targets);
        assert_eq!(err.key, "fos-frame-mm/bin/helper");
        assert_eq!(err.reason, RegistryReason::DisallowedUnsafeTarget);

        // Attempting to admit a forbidden safe facade in unsafe-crates.toml fails.
        let mut bad_allow = load_repo_registries();
        bad_allow.unsafe_crates.push_str(
            "\n[[crates]]\npackage = \"fos-frame-api\"\ntarget_kind = \"lib\"\ntarget_name = \"fos_frame_api\"\ncategory = \"privileged\"\nreason = \"forbidden facade\"\n",
        );
        let err =
            check_registry_texts(&bad_allow.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::UnsafeCrates);
        assert_eq!(err.key, "fos-frame-api");
        assert_eq!(err.reason, RegistryReason::ForbiddenAllowlistEntry);

        // Source scanner ignores comments/strings/c-strings/unsafe_code and catches real `unsafe` blocks.
        let sample = r##"
#![forbid(unsafe_code)]
// unsafe { comment }
/* nested /* unsafe */ comment */
const S: &str = "unsafe fn fake() {}";
const R: &str = r#"unsafe { raw }"#;
const C: char = '\'';
const CS: &core::ffi::CStr = c"unsafe cstr";
fn real() {
    unsafe { core::hint::unreachable_unchecked() }
}
"##;
        let lines = |source: &str| -> Vec<u64> {
            let sites = scan_rust_unsafe_sites(source);
            sites.iter().map(|site| site.line).collect()
        };
        assert_eq!(lines(sample), [10]);
        assert_eq!(lines("unsafe fn f() { unsafe {} }"), [1, 1]);
        assert_eq!(
            lines("const global_asm: u8 = 0;\ncore::arch::global_asm!(\"nop\");\n"),
            [2]
        );
        assert_eq!(
            lines(
                "core::arch::global_asm\n    !(\"nop\");\ncore::arch::global_asm /* hide */ !(\"nop\");\ncore::arch::naked_asm!(\"ret\");\n"
            ),
            [1, 3, 4]
        );
        // Wave 11: multi-byte UTF-8 char literal before quote char & raw-identifier asm macros.
        assert_eq!(
            lines("fn f(c: char) -> bool { match c { '§'|'\"' => true, _ => unsafe { false } } }"),
            [1]
        );
        assert_eq!(
            lines("core::arch::r#global_asm!(\"nop\");\ncore::arch::r#naked_asm!(\"ret\");\n"),
            [1, 2]
        );
        assert!(check_cargo_edges(&[]).is_err());
    }

    #[test]
    fn an_unsafe_site_has_the_item_that_encloses_or_follows_it() {
        let items = |source: &str| -> Vec<String> {
            let sites = scan_rust_unsafe_sites(source);
            sites.into_iter().map(|site| site.item).collect()
        };
        for (source, item) in [
            ("fn a() {} fn b() { unsafe {} }", "b"),
            ("fn a() { if x { y() } unsafe {} }", "a"),
            ("fn a() { fn b() {} unsafe {} }", "a"),
            ("fn a() { struct S { b: u8 } unsafe {} }", "a"),
            ("fn a(b: fn(u8), c: [u8; 4]) { unsafe {} }", "a"),
            ("mod m { fn a() { unsafe {} } }", "m::a"),
            ("mod other; fn a() { unsafe {} }", "a"),
            ("impl Cell { fn get(&self) { unsafe {} } }", "Cell::get"),
            (
                "impl<const N: usize> Drop for Cell<'_, N> { fn drop(&mut self) { unsafe {} } }",
                "Cell.Drop::drop",
            ),
            (
                "impl<F: Fn() -> u8> a::Run for F where F: Send { fn run() { unsafe {} } }",
                "F.Run::run",
            ),
            (
                "impl Run<fn() -> u8> for F { fn run() { unsafe {} } }",
                "F.Run::run",
            ),
            ("fn a() where &'static B: C { unsafe {} }", "a"),
            (
                "trait T { fn a(); type B: C; fn d() { unsafe {} } }",
                "T::d",
            ),
            ("fn a() -> impl Iterator<Item = u8> { unsafe {} }", "a"),
            ("unsafe impl<T> Sync for Cell<T> {}", "Cell.Sync"),
            ("pub const unsafe fn a() {}", "a"),
            ("impl Cell { pub unsafe extern \"C\" fn a() {} }", "Cell::a"),
            ("unsafe extern \"C\" { fn a(); }", "extern"),
            ("extern \"C\" { fn a(); } fn b() { unsafe {} }", "b"),
            (
                "#[unsafe(no_mangle)] pub static mut A: [u8; 4] = [0; 4];",
                "A",
            ),
            (
                "#[unsafe(link_section = \".a\")] #[used] static A: u8 = 0;",
                "A",
            ),
            ("#[unsafe(naked)] extern \"C\" fn a() {}", "a"),
            ("fn a() { let f: unsafe extern \"C\" fn(u8) = b; }", "a"),
            ("type F = unsafe fn(u8); fn a() {}", "F"),
            ("const A: u8 = { b(); unsafe { c() } };", "A"),
            ("static A: *const u8 = b; fn c() { unsafe {} }", "c"),
            ("fn a<T, const N: usize>() { unsafe {} }", "a"),
            (
                "asm!(a = const b::C, d = const E); fn f() { unsafe {} }",
                "f",
            ),
            ("fn f() { asm!(a = const b::C, d = in(e) unsafe {}) }", "f"),
            ("a(&raw const b::C); fn f() { unsafe {} }", "f"),
            (
                "fn a() { let b = 'x'; let c: &'static str = \"\"; unsafe {} }",
                "a",
            ),
            // A block among the arguments in the head is no body.
            ("fn a() -> Buf<{ N }> { unsafe {} }", "a"),
            ("impl Buf<{ N }> { fn a() { unsafe {} } }", "Buf::a"),
            (
                "fn a<const N: usize = { 1 }>(b: fn() -> u8) -> C<D<N>> { unsafe {} }",
                "a",
            ),
            (
                "trait T<F = fn() -> u8, const N: u8 = { 1 }> { fn a() { unsafe {} } }",
                "T::a",
            ),
            (
                "fn a() where B: C<{ N }>, { b(); } fn c() { unsafe {} }",
                "c",
            ),
            ("const A: u8 = { 1 } + unsafe { b() };", "A"),
            // What a macro call names ends with the call.
            ("m!(static A: u8); fn f() { unsafe {} }", "f"),
            ("m! { static A: u8 = 0 } fn f() { unsafe {} }", "f"),
            ("m![fn a]; fn f() { unsafe {} }", "f"),
            ("fn f() { m!(static A: u8); unsafe {} }", "f"),
            // The `;` ends the constant, also inside the call.
            ("m!(static F: unsafe fn(u8) = b; fn c() {})", "F"),
            // A function inside the block does not name it.
            ("fn a() { unsafe { fn b() {} } }", "a"),
            ("fn r#type() { unsafe {} }", "r#type"),
            ("macro_rules! m { ($a:ident) => { unsafe { $a() } }; }", "m"),
            ("global_asm!(\"nop\");", "global_asm"),
            ("fn a() {} core::arch::global_asm!(\"nop\");", "global_asm"),
        ] {
            assert_eq!(items(source), [item], "{source}");
        }
        assert_eq!(
            items("unsafe fn a() { unsafe {} } unsafe impl Send for B {}"),
            ["a", "a", "B.Send"]
        );
    }

    #[test]
    fn an_unsafe_site_takes_the_id_of_the_comment_right_before_it() {
        let ids = |source: &str| -> Vec<Option<String>> {
            let sites = scan_rust_unsafe_sites(source);
            sites.into_iter().map(|site| site.id).collect()
        };
        for source in [
            "// SAFETY: SITE-A-1: why\nunsafe {}",
            "// SAFETY: SITE-A-1\nunsafe {}",
            "// SAFETY: SITE-A-1: why,\n// and more; {of} it.\nlet x = unsafe {};",
            "// SAFETY: SITE-A-1: why\nlet x: [u8; 4] = unsafe {};",
            "// SAFETY: SITE-A-1: why\n#[unsafe(no_mangle)]\nfn a() {}",
            "// SAFETY: SITE-A-1: why\ncore::arch::global_asm!(\"nop\");",
            "// SAFETY: SITE-B-1: replaced\n// SAFETY: SITE-A-1: why\nunsafe {}",
            "a(// SAFETY: SITE-A-1: why\nunsafe {});",
            "// SAFETY: SITE-A-1: why\nlet (a, b): C<D, E> = a(b, unsafe {});",
            "/// SAFETY: SITE-A-1: why\nunsafe fn a() {}",
            // A wrapped list between the comment and the site.
            "// SAFETY: SITE-A-1: why\nlet (\na,\nb,\n) = unsafe {};",
            "// SAFETY: SITE-A-1: why\n#[expect(\na,\nreason = \"b\"\n)]\nunsafe {}",
            "// SAFETY: SITE-A-1: why\na(b, // why\nunsafe {});",
        ] {
            assert_eq!(ids(source), [Some("SITE-A-1".to_owned())], "{source}");
        }
        for source in [
            "unsafe {}",
            "// SAFETY: why\nunsafe {}",
            // An id elsewhere in the text names some other site.
            "// SAFETY: as for SITE-A-1: why\nunsafe {}",
            "// SAFETY: SITE-A-1 why\nunsafe {}",
            "// SAFETY: SITE-A-1x: why\nunsafe {}",
            "// SAFETY: SITE-: why\nunsafe {}",
            "// SITE-A-1: why\nunsafe {}",
            "let a = \"SAFETY: SITE-A-1: why\"; unsafe {}",
            // Code that is commented out has no site any more.
            "// // SAFETY: SITE-A-1: why\n// unsafe {}\nunsafe {}",
            "//// SAFETY: SITE-A-1: why\n// unsafe {}\nunsafe {}",
            "// a(); // SAFETY: SITE-A-1: why\nunsafe {}",
            // The next match arm or argument has another site.
            "// SAFETY: SITE-A-1: why\n0 => a(),\n_ => unsafe {}",
            "// SAFETY: SITE-A-1: why\na(b), // why\nunsafe {}",
            "a(\n// SAFETY: SITE-A-1: why\nb,\nunsafe {})",
            // The comment belongs to what stands around the block.
            "// SAFETY: SITE-A-1: why\nfn a() {\nunsafe {}\n}",
            "// SAFETY: SITE-A-1: why\nmod m { core::arch::global_asm!(\"nop\"); }",
            // The comment belongs to the statement or block that has ended.
            "// SAFETY: SITE-A-1: why\nlet a = 1;\nunsafe {}",
            "// SAFETY: SITE-A-1: why\na(b, [0; 4]);\nunsafe {}",
            "{ a() // SAFETY: SITE-A-1: why\n}\nunsafe {}",
            "// SAFETY: SITE-A-1: why\n// SAFETY: without\nunsafe {}",
            "// SAFETY: SITE-A-1: why\nlet a = // SAFETY: without\nunsafe {}",
        ] {
            assert_eq!(ids(source), [None], "{source}");
        }
        // Each site needs an id of its own.
        let source = "// SAFETY: SITE-A-1: why\n#[unsafe(naked)]\nunsafe extern \"C\" fn a() {}";
        assert_eq!(ids(source), [Some("SITE-A-1".to_owned()), None]);
    }

    #[test]
    fn layer_edges_and_proof_subjects_reject_violations_and_preserve_graft_cap_edge() {
        // Valid Graft -> fos-nucleus-cap-api and Graft -> Graft edges are preserved (FOS-INV-10),
        // while direct Graft -> Nucleus internal or Frame dependencies are rejected.
        assert!(is_allowed_cargo_edge(
            "fos-graft-core",
            "fos-nucleus-cap-api",
            "normal"
        ));
        assert!(is_allowed_cargo_edge(
            "fos-graft-core",
            "fos-graft-abi-aarch64",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-graft-core",
            "fos-nucleus-region",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-graft-abi-aarch64",
            "fos-frame-aarch64",
            "normal"
        ));
        assert!(is_allowed_cargo_edge(
            "fos-nucleus-vm",
            "fos-frame-api",
            "normal"
        ));
        assert!(is_allowed_cargo_edge(
            "fos-blockd",
            "fos-drv-nvme",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-nucleus-vm",
            "fos-frame-x86_64",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "registry-check",
            "fos-seam",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-atlasd",
            "fos-drv-nvme",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-seam-hosted",
            "fos-simdev",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge("fos-atlasd", "fos-frm11", "normal"));
        assert!(!is_allowed_cargo_edge(
            "fos-atlasd",
            "fos-lab-asupersync",
            "normal"
        ));
        assert!(is_allowed_cargo_edge(
            "fos-lab-asupersync",
            "fos-lab",
            "normal"
        ));
        assert!(!is_allowed_cargo_edge(
            "fos-seam-hosted",
            "fos-fuzz",
            "normal"
        ));

        // Shipped crate -> fos-lab fails.
        let mut edges = live_scaffold_edges();
        edges.push(CargoEdgeObservation {
            from: "fos-seam-hosted".into(),
            to: "fos-lab".into(),
            kind: "normal".into(),
        });
        let err = check_cargo_edges(&edges).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Edges);
        assert_eq!(err.key, "fos-seam-hosted->fos-lab:normal");
        assert_eq!(err.reason, RegistryReason::ForbiddenCargoEdge);

        // Graft -> Nucleus internal fails while valid Graft -> cap-api passes first.
        let mut graft_edges = live_scaffold_edges();
        graft_edges.push(CargoEdgeObservation {
            from: "fos-graft-core".into(),
            to: "fos-nucleus-cap-api".into(),
            kind: "normal".into(),
        });
        assert_eq!(check_cargo_edges(&graft_edges), Ok(()));
        graft_edges.push(CargoEdgeObservation {
            from: "fos-graft-core".into(),
            to: "fos-nucleus-object".into(),
            kind: "normal".into(),
        });
        let err = check_cargo_edges(&graft_edges).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Edges);
        assert_eq!(err.key, "fos-graft-core->fos-nucleus-object:normal");
        assert_eq!(err.reason, RegistryReason::ForbiddenCargoEdge);

        // Dropping a due model subject, missing owner in EVERY due model, and late-gate receipt all fail specifically.
        let base = load_repo_registries();
        let mut late = load_repo_registries();
        late.proof_manifest = base
            .proof_manifest
            .replace("receipt_gate = \"G0\"", "receipt_gate = \"G1\"");
        let err = check_registry_texts(&late.as_texts(), &[], &live_scaffold_edges()).unwrap_err();
        assert_eq!(err.group, RegistryGroup::ProofManifest);
        assert_eq!(err.key, "M1");
        assert_eq!(err.reason, RegistryReason::LateGateReceipt);

        for (model, owner) in [("M1", "NUC.02"), ("M2", "NUC.01")] {
            let mut missing_owner = load_repo_registries();
            missing_owner.proof_manifest =
                base.proof_manifest
                    .replacen(&format!("owner = \"{owner}\""), "owner = \"\"", 1);
            let err = check_registry_texts(&missing_owner.as_texts(), &[], &live_scaffold_edges())
                .unwrap_err();
            assert_eq!(err.group, RegistryGroup::ProofManifest);
            assert_eq!(err.key, model);
            assert_eq!(err.reason, RegistryReason::MissingModelOwner);
        }

        let mut missing_subj = load_repo_registries();
        let cut = base
            .proof_manifest
            .find("\n[[models]]\nid = \"M2\"")
            .unwrap();
        missing_subj.proof_manifest = format!("{}\n", &base.proof_manifest[..cut]);
        let err = check_registry_texts(&missing_subj.as_texts(), &[], &live_scaffold_edges())
            .unwrap_err();
        assert_eq!(err.group, RegistryGroup::ProofManifest);
        assert_eq!(err.key, "M2/NUC.01/G0");
        assert_eq!(err.reason, RegistryReason::MissingModelSubject);

        // Wave 11: lab/vlab/seam-hosted-ffi edge enforcement & proof_manifest schema tightening.
        assert!(!crate::registries::is_allowed_cargo_edge(
            "fos-atlasd",
            "fos-vlab-ptrace",
            "normal"
        ));
        assert!(!crate::registries::is_allowed_cargo_edge(
            "fos-atlasd",
            "fos-lab-net",
            "normal"
        ));
        assert!(!crate::registries::is_allowed_cargo_edge(
            "fos-atlasd",
            "fos-seam-hosted-ffi",
            "normal"
        ));
        assert!(crate::registries::is_allowed_cargo_edge(
            "fos-seam-hosted",
            "fos-seam-hosted-ffi",
            "normal"
        ));
        let mut smuggled_proof = load_repo_registries();
        smuggled_proof.proof_manifest = base.proof_manifest.replacen(
            "receipt_status = \"pending\"\n",
            "receipt_status = \"pending\"\nproof_verdict = \"passed\"\n",
            1,
        );
        assert_ne!(smuggled_proof.proof_manifest, base.proof_manifest);
        assert_eq!(
            check_registry_texts(&smuggled_proof.as_texts(), &[], &live_scaffold_edges())
                .unwrap_err()
                .reason,
            RegistryReason::UnsupportedSchema
        );
    }

    #[test]
    fn toml_parser_rejects_duplicate_keys_and_tables() {
        assert!(toml::parse("schema = 01\n").is_err());
        assert!(toml::parse("schema = 1\nschema = 1\n").is_err());
        assert!(toml::parse("[policy]\na = \"x\"\n[policy]\nb = \"y\"\n").is_err());
        let doc = toml::parse("schema = 1\n[paths.status]\nx86_64 = \"a#b\"\n").unwrap();
        assert_eq!(doc.tables["paths.status"].get_str("x86_64"), Some("a#b"));
    }

    #[test]
    fn rel02_claims_rejects_missing_gate_embedding_promotion_and_stale_commit() {
        let claims =
            fs::read_to_string(repo_root().join("registries/claims.toml")).expect("claims.toml");
        let commit = "7a3e27252ee1f84fab9a87cf101aef8a632351e8";
        let lanes = [
            ("controls", "Simulated"),
            ("services", "Hosted+Simulated"),
            ("registry-check", "Static"),
            ("GOV.02 registries and unsafe ledger", "Static"),
            ("NUC.01/02 differential", "Simulated"),
            ("FRM.02 QEMU x86_64", "Native"),
        ]
        .map(|(lane, embedding)| GateLaneObservation {
            lane: lane.into(),
            verdict: "passed".into(),
            embedding: embedding.into(),
            commit: commit.into(),
        })
        .to_vec();
        let rep = check_claims_text(&claims, commit, &lanes)
            .expect("live claims.toml passes with matching lanes");
        assert_eq!(rep.claims, 7);
        assert_eq!(rep.targets, 3);
        assert_eq!(rep.unrun, 1);

        // Missing supporting gate result fails registry-check, and so does one that did not pass.
        let err = check_claims_text(&claims, commit, &lanes[1..]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Claims);
        assert_eq!(err.key, "CLM-01");
        assert_eq!(err.reason, RegistryReason::MissingGateResult);
        for verdict in ["failed", "did not run"] {
            let mut worse = lanes.clone();
            worse[5].verdict = verdict.into();
            let err = check_claims_text(&claims, commit, &worse).unwrap_err();
            assert_eq!(err.key, "CLM-07");
            assert_eq!(err.reason, RegistryReason::MissingGateResult);
        }

        // Presenting Hosted success as Native fails registry-check.
        let promoted = claims.replace(
            "state = \"hosted\"\nembedding = \"Hosted+Simulated\"",
            "state = \"native\"\nembedding = \"Native\"",
        );
        let err = check_claims_text(&promoted, commit, &lanes).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Claims);
        assert_eq!(err.key, "CLM-02");
        assert_eq!(err.reason, RegistryReason::EmbeddingMismatch);

        // An observation of another commit fails registry-check.
        let other = "76cd228000000000000000000000000000000000";
        let err = check_claims_text(&claims, other, &lanes).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Claims);
        assert_eq!(err.key, "CLM-01");
        assert_eq!(err.reason, RegistryReason::StaleCommit);
        // A claim has to say what its lane does not show.
        let silent = claims.replacen("limits = ", "note = ", 1);
        let err = check_claims_text(&silent, commit, &lanes).unwrap_err();
        assert_eq!(err.key, "limits");
        assert_eq!(err.reason, RegistryReason::ParseError);
        let mut duplicate = lanes.clone();
        duplicate.push(lanes[0].clone());
        assert_eq!(
            check_claims_text(&claims, commit, &duplicate)
                .unwrap_err()
                .reason,
            RegistryReason::DuplicateId
        );
        let mut missing = lanes.clone();
        missing[0].commit.clear();
        assert_eq!(
            check_claims_text(&claims, commit, &missing)
                .unwrap_err()
                .reason,
            RegistryReason::StaleCommit
        );
        // Wave 11: typo section [[claim]] and whitespace-only gate_lane.lane fail closed.
        let mut typo_claims = claims.clone();
        typo_claims.push_str("\n[[claim]]\nid = \"CLM-99\"\n");
        assert_eq!(
            check_claims_text(&typo_claims, commit, &lanes)
                .unwrap_err()
                .reason,
            RegistryReason::UnsupportedSchema
        );
        let mut blank_lane = lanes;
        blank_lane[0].lane = "   ".into();
        assert_eq!(
            check_claims_text(&claims, commit, &blank_lane)
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
    }

    #[test]
    fn gov06_deps_admission_and_closure_rejects_unreviewed_transitive_tokio_and_kernel_ext() {
        use crate::registries::{DepClosureObservation, check_deps_text};

        let deps = fs::read_to_string(repo_root().join("registries/deps.toml")).expect("deps.toml");

        // Four open §32.5 areas, two open GOV.09 tools, and the decided LAB.10 TLC jar.
        let live_rep = check_deps_text(&deps, &[]).expect("live deps.toml must pass GOV.06");
        assert_eq!(live_rep.decisions, 11);
        assert_eq!(live_rep.decided, 5);
        assert_eq!(live_rep.open, 6);
        assert_eq!(live_rep.tools, 3);
        assert_eq!(live_rep.closure_edges, 0);

        for wrong in [
            deps.replacen("jar_sha256 = ", "llvm = ", 1),
            deps.replacen("jar_sha256 = \"", "jar_sha256 = \"z", 1),
            deps.replacen("tool = \"tlc\"", "tool = \"other\"", 1),
        ] {
            let err = check_deps_text(&wrong, &[]).unwrap_err();
            assert_eq!(err.key, "DEP-TOOL-TLC");
            assert_eq!(err.reason, RegistryReason::InvalidToolRow);
        }

        // Smuggling crates under live [OPEN] rows (DEP-CERTS or DEP-COMPRESS) fails closed.
        let open_smuggle = vec![DepClosureObservation {
            decision_id: "DEP-CERTS".into(),
            root_crate: "x509-parser".into(),
            transitive_crate: "x509-parser".into(),
        }];
        let err = check_deps_text(&deps, &open_smuggle).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.key, "DEP-CERTS/x509-parser");
        assert_eq!(err.reason, RegistryReason::UnreviewedTransitiveDep);

        let open_compress = vec![DepClosureObservation {
            decision_id: "DEP-COMPRESS".into(),
            root_crate: "fgit-deflate".into(),
            transitive_crate: "fgit-deflate".into(),
        }];
        let err = check_deps_text(&deps, &open_compress).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.key, "DEP-COMPRESS/fgit-deflate");
        assert_eq!(err.reason, RegistryReason::UnreviewedTransitiveDep);

        // 2. Synthetic reviewed-family fixture exercises full transitive-closure admission checks
        // once DEP-SVC-CRYPTO and DEP-COMPRESS carry concrete review evidence and unsafe digests.
        let reviewed_deps = deps
            .replacen(
                "id = \"DEP-SVC-CRYPTO\"\n\
area = \"service-crypto\"\n\
need = \"TLS, SSH, signatures, key exchange and authenticated encryption for services\"\n\
status = \"open\"\n\
owner = \"owner\"\n\
review_due = \"2026-12-31\"\n\
deciding_gate = \"G2\"\n\
scope = \"service\"\n\
why_no_suite = \"[OPEN] Candidate reuse of suite fgit-ssh and asupersync tls-core/crypto_provider hooks remains open until constellation.lock pins revisions and owner reviews the ring-free pure-Rust closure.\"\n\
admitted_crates = []\n\
transitive_closure = []\n\
unsafe_digest = \"none\"",
                "id = \"DEP-SVC-CRYPTO\"\n\
area = \"service-crypto\"\n\
need = \"TLS, SSH, signatures, key exchange and authenticated encryption for services\"\n\
status = \"decided\"\n\
reviewer = \"synthetic-test-reviewer\"\n\
review_evidence = \"synthetic-reviewed-fixture-g2\"\n\
scope = \"service\"\n\
why_no_suite = \"Synthetic reviewed fixture for transitive closure verification.\"\n\
admitted_crates = [\"fgit-ssh\", \"asupersync\"]\n\
transitive_closure = [\"fgit-ssh\", \"asupersync\"]\n\
unsafe_digest = \"1111111111111111111111111111111111111111111111111111111111111111\"",
                1,
            )
            .replacen(
                "id = \"DEP-COMPRESS\"\n\
area = \"compression\"\n\
need = \"DEFLATE for git packs and Depot layers, pure-Rust zstd for image layers, fast memory codec\"\n\
status = \"open\"\n\
owner = \"owner\"\n\
review_due = \"2026-12-31\"\n\
deciding_gate = \"G1\"\n\
scope = \"service\"\n\
why_no_suite = \"[OPEN] Candidate suite fgit-deflate, confined pure-Rust zstd decoder and in-house fast memory codec remain open until constellation.lock pins revisions and owner reviews transitive closures; no C codec natively.\"\n\
admitted_crates = []\n\
transitive_closure = []\n\
unsafe_digest = \"none\"",
                "id = \"DEP-COMPRESS\"\n\
area = \"compression\"\n\
need = \"DEFLATE for git packs and Depot layers, pure-Rust zstd for image layers, fast memory codec\"\n\
status = \"decided\"\n\
reviewer = \"synthetic-test-reviewer\"\n\
review_evidence = \"synthetic-reviewed-fixture-g1\"\n\
scope = \"service\"\n\
why_no_suite = \"Synthetic reviewed fixture for transitive closure verification.\"\n\
admitted_crates = [\"fgit-deflate\"]\n\
transitive_closure = [\"fgit-deflate\"]\n\
unsafe_digest = \"2222222222222222222222222222222222222222222222222222222222222222\"",
                1,
            );

        let clean_edges = vec![
            DepClosureObservation {
                decision_id: "DEP-SVC-CRYPTO".into(),
                root_crate: "fgit-ssh".into(),
                transitive_crate: "fgit-ssh".into(),
            },
            DepClosureObservation {
                decision_id: "DEP-SVC-CRYPTO".into(),
                root_crate: "asupersync".into(),
                transitive_crate: "asupersync".into(),
            },
            DepClosureObservation {
                decision_id: "DEP-COMPRESS".into(),
                root_crate: "fgit-deflate".into(),
                transitive_crate: "fgit-deflate".into(),
            },
        ];
        let rep = check_deps_text(&reviewed_deps, &clean_edges)
            .expect("synthetic reviewed fixture must pass GOV.06");
        assert_eq!(rep.decisions, 11);
        assert_eq!(rep.decided, 7);
        assert_eq!(rep.open, 4);
        assert_eq!(rep.tools, 3);
        assert_eq!(rep.closure_edges, 3);

        // Seeded fault 1 (fos-oiv1l Notes): substitute an unreviewed transitive dep in a permitted family.
        let mut substituted = clean_edges.clone();
        substituted[2].transitive_crate = "unreviewed-zlib-ng-sys".into();
        let err = check_deps_text(&reviewed_deps, &substituted).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 3);
        assert_eq!(err.key, "DEP-COMPRESS/unreviewed-zlib-ng-sys");
        assert_eq!(err.reason, RegistryReason::UnreviewedTransitiveDep);

        // Seeded fault 2: Tokio ecosystem crate injected anywhere fails closed.
        let mut tokio_edges = clean_edges.clone();
        tokio_edges[1].transitive_crate = "tokio-runtime".into();
        let err = check_deps_text(&reviewed_deps, &tokio_edges).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 2);
        assert_eq!(err.key, "DEP-SVC-CRYPTO/tokio-runtime");
        assert_eq!(err.reason, RegistryReason::ForbiddenTokioCrate);

        // Seeded fault 3: External crate injected into kernel scope fails closed (C2).
        let kernel_ext = vec![DepClosureObservation {
            decision_id: "DEP-KERNEL-CRYPTO".into(),
            root_crate: "rand_core".into(),
            transitive_crate: "rand_core".into(),
        }];
        let err = check_deps_text(&deps, &kernel_ext).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "DEP-KERNEL-CRYPTO/rand_core");
        assert_eq!(err.reason, RegistryReason::KernelExternalCrate);

        // Seeded fault 4: Decided row with pending unsafe_digest fails closed.
        let pending_digest = deps.replacen(
            "unsafe_digest = \"none\"",
            "unsafe_digest = \"pending-constellation-lock\"",
            1,
        );
        let err = check_deps_text(&pending_digest, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "DEP-KERNEL-CRYPTO");
        assert_eq!(err.reason, RegistryReason::InvalidClosureSpec);

        // Seeded fault 5: Decided row missing reviewer fails closed.
        let no_reviewer = deps.replacen(
            "reviewer = \"plan-C2-zero-external-crates\"",
            "reviewer = \"\"",
            1,
        );
        let err = check_deps_text(&no_reviewer, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "DEP-KERNEL-CRYPTO");
        assert_eq!(err.reason, RegistryReason::MissingReviewer);

        // Seeded fault 6: Decided row missing review_evidence fails closed.
        let no_evidence = deps.replacen(
            "review_evidence = \"known-answer-vectors-only:blake3-b3sum-1.8.7,ed25519-rfc8032,sha256-fips180-4,hkdf-rfc5869,chacha20poly1305-rfc8439,x25519-rfc7748,hpke-rfc9180-a21-openssl-4.1.0;independent-crypto-audit-pending\"",
            "review_evidence = \"\"",
            1,
        );
        let err = check_deps_text(&no_evidence, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "DEP-KERNEL-CRYPTO");
        assert_eq!(err.reason, RegistryReason::MissingReviewer);

        // Seeded fault 7: [OPEN] row missing ISO date fails closed.
        let bad_date = deps.replacen("review_due = \"2026-12-31\"", "review_due = \"tbd\"", 1);
        let err = check_deps_text(&bad_date, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 2);
        assert_eq!(err.key, "DEP-SVC-CRYPTO");
        assert_eq!(err.reason, RegistryReason::MissingOpenMetadata);

        // Seeded fault 8: Native C dependency on non-confined-helper row fails closed.
        let native_c = deps.replacen("no_c = true", "no_c = false", 1);
        let err = check_deps_text(&native_c, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 1);
        assert_eq!(err.key, "DEP-KERNEL-CRYPTO");
        assert_eq!(err.reason, RegistryReason::ForbiddenNativeC);

        // Seeded fault 9: Dropping a required §32.5 area fails closed.
        let cut = deps
            .find("\n[[decisions]]\nid = \"DEP-SHADER-FRONTEND\"")
            .unwrap();
        let missing_area = format!("{}\n", &deps[..cut]);
        let err = check_deps_text(&missing_area, &[]).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.key, "shader-frontend");
        assert_eq!(err.reason, RegistryReason::MissingRequiredArea);

        // Wave 11: invalid leap-day ISO date, placeholder reviewer, underscore Tokio/axum,
        // empty-admitted non-empty-closure, leading-zero LLVM, and typo section fail closed.
        let bad_leap = deps.replacen(
            "review_due = \"2026-12-31\"",
            "review_due = \"2026-02-29\"",
            1,
        );
        assert_eq!(
            check_deps_text(&bad_leap, &[]).unwrap_err().reason,
            RegistryReason::MissingOpenMetadata
        );
        let placeholder_rev = deps.replacen(
            "reviewer = \"plan-C2-zero-external-crates\"",
            "reviewer = \"TBD\"",
            1,
        );
        assert_eq!(
            check_deps_text(&placeholder_rev, &[]).unwrap_err().reason,
            RegistryReason::MissingReviewer
        );
        for tokio_like in [
            "hyper_util",
            "hyper",
            "hyper-tls",
            "axum-core",
            "tower_http",
            "tower",
            "tower-service",
            "tonic",
            "mio",
            "reqwest",
            "warp",
        ] {
            let bad_tokio = reviewed_deps.replacen(
                "transitive_closure = [\"fgit-ssh\", \"asupersync\"]",
                &format!("transitive_closure = [\"fgit-ssh\", \"asupersync\", \"{tokio_like}\"]"),
                1,
            );
            assert_eq!(
                check_deps_text(&bad_tokio, &[]).unwrap_err().reason,
                RegistryReason::ForbiddenTokioCrate,
                "{tokio_like}"
            );
        }
        let orphan_closure = deps.replacen(
            "why_no_suite = \"registry-check and fos-mir-gate use std only; any future service serialization crate remains subject to constellation.lock admission.\"\nadmitted_crates = []\ntransitive_closure = []",
            "why_no_suite = \"registry-check and fos-mir-gate use std only; any future service serialization crate remains subject to constellation.lock admission.\"\nadmitted_crates = []\ntransitive_closure = [\"foo\"]",
            1,
        );
        assert_ne!(orphan_closure, deps);
        assert_eq!(
            check_deps_text(&orphan_closure, &[]).unwrap_err().reason,
            RegistryReason::InvalidClosureSpec
        );
        let leading_zero_llvm = deps.replacen("llvm = \"21.1.8\"", "llvm = \"021.1.8\"", 1);
        assert_eq!(
            check_deps_text(&leading_zero_llvm, &[]).unwrap_err().reason,
            RegistryReason::InvalidToolRow
        );
        let mut extra_dep_section = deps.clone();
        extra_dep_section.push_str("\n[[decision]]\nid = \"DEP-TYPO\"\n");
        assert_eq!(
            check_deps_text(&extra_dep_section, &[]).unwrap_err().reason,
            RegistryReason::UnsupportedSchema
        );
    }

    #[test]
    fn gov06_deps_advisory_exceptions_schema_matches_advisory_audit() {
        use crate::registries::check_deps_text;

        let deps = fs::read_to_string(repo_root().join("registries/deps.toml")).expect("deps.toml");

        let valid = format!(
            "{deps}\n[[advisory_exceptions]]\n\
             id = \"RUSTSEC-2026-0620\"\n\
             crate = \"curve25519-dalek\"\n\
             lock = \"crates/services/ffsd/Cargo.lock\"\n\
             expires = \"2027-01-28\"\n\
             reason = \"nats signing code is unreferenced\"\n\
             bead = \"fos-h114l\"\n"
        );
        assert!(
            check_deps_text(&valid, &[]).is_ok(),
            "valid [[advisory_exceptions]] row should be accepted"
        );

        for (label, row, expected_reason) in [
            (
                "bad-id",
                "id = \"CVE-2026-0620\"\nreason = \"not reached\"\nbead = \"fos-h114l\"\n",
                RegistryReason::ParseError,
            ),
            (
                "placeholder-reason",
                "id = \"RUSTSEC-2026-0620\"\nreason = \"TODO\"\nbead = \"fos-h114l\"\n",
                RegistryReason::ParseError,
            ),
            (
                "bad-bead",
                "id = \"RUSTSEC-2026-0620\"\nreason = \"not reached\"\nbead = \"bad-id\"\n",
                RegistryReason::ParseError,
            ),
            (
                "bad-expires",
                "id = \"RUSTSEC-2026-0620\"\nreason = \"not reached\"\nbead = \"fos-h114l\"\nexpires = \"2026-02-31\"\n",
                RegistryReason::ParseError,
            ),
            (
                "escaping-lock",
                "id = \"RUSTSEC-2026-0620\"\nreason = \"not reached\"\nbead = \"fos-h114l\"\nlock = \"../Cargo.lock\"\n",
                RegistryReason::ParseError,
            ),
            (
                "unknown-field",
                "id = \"RUSTSEC-2026-0620\"\nreason = \"not reached\"\nbead = \"fos-h114l\"\nextra = \"nope\"\n",
                RegistryReason::UnsupportedSchema,
            ),
            (
                "tokio-crate",
                "id = \"RUSTSEC-2026-0620\"\ncrate = \"tokio\"\nreason = \"not reached\"\nbead = \"fos-h114l\"\n",
                RegistryReason::ForbiddenTokioCrate,
            ),
        ] {
            let bad = format!("{deps}\n[[advisory_exceptions]]\n{row}");
            assert_eq!(
                check_deps_text(&bad, &[]).unwrap_err().reason,
                expected_reason,
                "case {label}"
            );
        }

        let dup = format!(
            "{deps}\n[[advisory_exceptions]]\n\
             id = \"RUSTSEC-2026-0620\"\ncrate = \"curve25519-dalek\"\nreason = \"first\"\nbead = \"fos-h114l\"\n\n\
             [[advisory_exceptions]]\n\
             id = \"RUSTSEC-2026-0620\"\ncrate = \"curve25519_dalek\"\nreason = \"dup\"\nbead = \"fos-h114l\"\n"
        );
        assert_eq!(
            check_deps_text(&dup, &[]).unwrap_err().reason,
            RegistryReason::DuplicateId
        );
    }

    #[test]
    fn gov09_g2_dev_tool_rows_and_genmc_record_refusal() {
        use crate::registries::{GenmcToolsReport, check_deps_text, check_genmc_record_text};

        let deps = fs::read_to_string(repo_root().join("registries/deps.toml")).expect("deps.toml");
        let sample_record = r#"{"case":"publication-release","compiler":"rustc 1.100.0-nightly (908501772 2026-08-30)","coverage":"bounded","diagnostics":[],"digest":"56df42786f145dfd56df42786f145dfd56df42786f145dfd56df42786f145dfd","genmc":"v0.20.0 fab5bba","genmc_llvm":"21.1.8","harness_sha256":"1111111111111111111111111111111111111111111111111111111111111111","intrinsics":[],"ir_sha256":"2222222222222222222222222222222222222222222222222222222222222222","model":"rc11","proof_llvm":"21.1.8","proof_rustc":"1.93.0 (254b59607 2026-01-19)","result":"executions=2 blocked=0","schema":2,"spec_sha256":"3333333333333333333333333333333333333333333333333333333333333333","subject_receipt":"4444444444444444444444444444444444444444444444444444444444444444","subject_sha256":"5555555555555555555555555555555555555555555555555555555555555555","threads":1,"trace_divergent":[],"trace_matched":["Wrlx"],"trace_uncompared":[],"trace_unexercised":[],"unroll":2,"verdict":"bounded-clean","warnings":[]}"#;

        // 1. Live deps.toml carries both GenMC and proof-rustc as explicit [OPEN] dev-tool rows.
        assert_eq!(
            check_genmc_record_text(&deps, sample_record, false),
            Ok(GenmcToolsReport {
                matched_tools: 2,
                decided_tools: 0,
                open_tools: 2,
            })
        );
        // Obsolete schema 1, unknown schema 3, missing fields, and extra fields fail closed.
        let schema1 = sample_record.replacen("\"schema\":2", "\"schema\":1", 1);
        assert_eq!(
            check_genmc_record_text(&deps, &schema1, false)
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
        let schema3 = sample_record.replacen("\"schema\":2", "\"schema\":3", 1);
        assert_eq!(
            check_genmc_record_text(&deps, &schema3, false)
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
        let missing_trace = sample_record.replacen("\"trace_matched\":[\"Wrlx\"],", "", 1);
        assert_eq!(
            check_genmc_record_text(&deps, &missing_trace, false)
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );
        let extra_field =
            sample_record.replacen("\"warnings\":[]}", "\"warnings\":[],\"extra\":1}", 1);
        assert_eq!(
            check_genmc_record_text(&deps, &extra_field, false)
                .unwrap_err()
                .reason,
            RegistryReason::ParseError
        );

        // 2. Promotion gating (`require_decided = true`) refuses live [OPEN] dev-tool rows.
        let err = check_genmc_record_text(&deps, sample_record, true).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.row, 9);
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::UnreviewedDevTool);

        // 3. Synthetic reviewed fixture with both dev-tool rows decided passes `require_decided`.
        let reviewed_tools = deps
            .replacen(
                "id = \"DEP-TOOL-GENMC\"\n\
area = \"dev-tool\"\n\
tool = \"genmc\"\n\
pin = \"v0.20.0 fab5bba\"\n\
llvm = \"21.1.8\"\n\
source = \"https://github.com/MPI-SWS/genmc\"\n\
ships = false\n\
need = \"Bounded RC11/IMM stateless model checking of reduced Rust protocols at pinned LLVM IR (GOV.09 G2 / LAB.10)\"\n\
status = \"open\"\n\
owner = \"owner\"\n\
review_due = \"2026-12-31\"\n\
deciding_gate = \"G2\"",
                "id = \"DEP-TOOL-GENMC\"\n\
area = \"dev-tool\"\n\
tool = \"genmc\"\n\
pin = \"v0.20.0 fab5bba\"\n\
llvm = \"21.1.8\"\n\
source = \"https://github.com/MPI-SWS/genmc\"\n\
ships = false\n\
need = \"Bounded RC11/IMM stateless model checking of reduced Rust protocols at pinned LLVM IR (GOV.09 G2 / LAB.10)\"\n\
status = \"decided\"\n\
reviewer = \"synthetic-tool-reviewer\"\n\
review_evidence = \"synthetic-reviewed-g2-genmc-pin\"",
                1,
            )
            .replacen(
                "id = \"DEP-TOOL-PROOF-RUSTC\"\n\
area = \"dev-tool\"\n\
tool = \"proof_rustc\"\n\
pin = \"1.93.0 (254b59607 2026-01-19)\"\n\
llvm = \"21.1.8\"\n\
source = \"https://static.rust-lang.org/dist/rust-1.93.0\"\n\
ships = false\n\
need = \"Separately pinned Rust proof compiler whose LLVM major matches GenMC v0.20.0 (LLVM 21.1.8 vs workspace nightly LLVM 23; plan §29.11)\"\n\
status = \"open\"\n\
owner = \"owner\"\n\
review_due = \"2026-12-31\"\n\
deciding_gate = \"G2\"",
                "id = \"DEP-TOOL-PROOF-RUSTC\"\n\
area = \"dev-tool\"\n\
tool = \"proof_rustc\"\n\
pin = \"1.93.0 (254b59607 2026-01-19)\"\n\
llvm = \"21.1.8\"\n\
source = \"https://static.rust-lang.org/dist/rust-1.93.0\"\n\
ships = false\n\
need = \"Separately pinned Rust proof compiler whose LLVM major matches GenMC v0.20.0 (LLVM 21.1.8 vs workspace nightly LLVM 23; plan §29.11)\"\n\
status = \"decided\"\n\
reviewer = \"synthetic-tool-reviewer\"\n\
review_evidence = \"synthetic-reviewed-g2-proof-rustc-pin\"",
                1,
            );
        assert_eq!(
            check_genmc_record_text(&reviewed_tools, sample_record, true),
            Ok(GenmcToolsReport {
                matched_tools: 2,
                decided_tools: 2,
                open_tools: 0,
            })
        );

        // 4. Drifted GenMC commit/pin is refused without echoing hostile canary bytes.
        let drifted_genmc = sample_record.replacen(
            "\"genmc\":\"v0.20.0 fab5bba\"",
            "\"genmc\":\"v0.20.0 CANARY_SECRET_TOKEN\"",
            1,
        );
        let err = check_genmc_record_text(&deps, &drifted_genmc, false).unwrap_err();
        assert_eq!(err.group, RegistryGroup::Deps);
        assert_eq!(err.key, "dev-tool/genmc");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);
        let rendered = err.to_string();
        assert!(rendered.contains("key=dev-tool/genmc"));
        assert!(!rendered.contains("CANARY_SECRET_TOKEN"));

        // 5. Drifted GenMC LLVM or mismatched LLVM major fails closed.
        let drifted_llvm = sample_record
            .replacen("\"genmc_llvm\":\"21.1.8\"", "\"genmc_llvm\":\"21.1.9\"", 1)
            .replacen("\"proof_llvm\":\"21.1.8\"", "\"proof_llvm\":\"21.1.9\"", 1);
        let err = check_genmc_record_text(&deps, &drifted_llvm, false).unwrap_err();
        assert_eq!(err.key, "dev-tool/genmc");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);

        let split_llvm =
            sample_record.replacen("\"proof_llvm\":\"21.1.8\"", "\"proof_llvm\":\"22.0.0\"", 1);
        let err = check_genmc_record_text(&deps, &split_llvm, false).unwrap_err();
        assert_eq!(err.key, "dev-tool/llvm-major");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);

        // 6. Drifted proof rustc pin (e.g. workspace nightly) fails closed.
        let drifted_rustc = sample_record.replacen(
            "\"proof_rustc\":\"1.93.0 (254b59607 2026-01-19)\"",
            "\"proof_rustc\":\"1.100.0-nightly (908501772 2026-08-30)\"",
            1,
        );
        let err = check_genmc_record_text(&deps, &drifted_rustc, false).unwrap_err();
        assert_eq!(err.key, "dev-tool/proof_rustc");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);

        // 7. Missing either tool row from deps.toml refuses the GenMC record.
        let cut_tools = deps
            .find("\n[[decisions]]\nid = \"DEP-TOOL-GENMC\"")
            .unwrap();
        let no_tools = format!("{}\n", &deps[..cut_tools]);
        let err = check_genmc_record_text(&no_tools, sample_record, false).unwrap_err();
        assert_eq!(err.key, "dev-tool/genmc");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);

        let cut_proof = deps
            .find("\n[[decisions]]\nid = \"DEP-TOOL-PROOF-RUSTC\"")
            .unwrap();
        let no_proof = format!("{}\n", &deps[..cut_proof]);
        let err = check_genmc_record_text(&no_proof, sample_record, false).unwrap_err();
        assert_eq!(err.key, "dev-tool/proof_rustc");
        assert_eq!(err.reason, RegistryReason::UnledgeredDevTool);

        // 8. Tool row invariants: ships must be explicitly false, scope must be tool,
        // source must be https://, admitted crates must stay empty, and tool names unique.
        let shipping_tool = deps.replacen("\nships = false\n", "\nships = true\n", 1);
        let err = check_deps_text(&shipping_tool, &[]).unwrap_err();
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::InvalidToolRow);

        let missing_ships = deps.replacen("\nships = false\n", "\n", 1);
        let err = check_deps_text(&missing_ships, &[]).unwrap_err();
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::InvalidToolRow);

        let wrong_scope = {
            let idx = deps.find("id = \"DEP-TOOL-GENMC\"").unwrap();
            format!(
                "{}{}",
                &deps[..idx],
                deps[idx..].replacen("scope = \"tool\"", "scope = \"service\"", 1)
            )
        };
        let err = check_deps_text(&wrong_scope, &[]).unwrap_err();
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::InvalidToolRow);

        let bad_source = deps.replacen(
            "source = \"https://github.com/MPI-SWS/genmc\"",
            "source = \"/tmp/local-genmc\"",
            1,
        );
        let err = check_deps_text(&bad_source, &[]).unwrap_err();
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::InvalidToolRow);

        let tool_with_crate = {
            let idx = deps.find("id = \"DEP-TOOL-GENMC\"").unwrap();
            format!(
                "{}{}",
                &deps[..idx],
                deps[idx..].replacen(
                    "admitted_crates = []",
                    "admitted_crates = [\"genmc-sys\"]",
                    1
                )
            )
        };
        let err = check_deps_text(&tool_with_crate, &[]).unwrap_err();
        assert_eq!(err.key, "DEP-TOOL-GENMC");
        assert_eq!(err.reason, RegistryReason::InvalidClosureSpec);

        let dup_tool = deps.replacen("tool = \"proof_rustc\"", "tool = \"genmc\"", 1);
        let err = check_deps_text(&dup_tool, &[]).unwrap_err();
        assert_eq!(err.key, "genmc");
        assert_eq!(err.reason, RegistryReason::DuplicateId);

        // 9. Strict JSON parsing refuses duplicate keys and whitespace-padded tool pins.
        let dup_key_json = sample_record.replacen(
            "\"genmc\":\"v0.20.0 fab5bba\"",
            "\"genmc\":\"v0.20.0 forged\",\"genmc\":\"v0.20.0 fab5bba\"",
            1,
        );
        let err = check_genmc_record_text(&deps, &dup_key_json, false).unwrap_err();
        assert_eq!(err.key, "genmc-record");
        assert_eq!(err.reason, RegistryReason::ParseError);

        let padded_pin_json = sample_record.replacen(
            "\"genmc\":\"v0.20.0 fab5bba\"",
            "\"genmc\":\" v0.20.0 fab5bba \"",
            1,
        );
        let err = check_genmc_record_text(&deps, &padded_pin_json, false).unwrap_err();
        assert_eq!(err.key, "genmc-record");
        assert_eq!(err.reason, RegistryReason::ParseError);
        assert!(crate::json::parse_object(r#"{"k":"\u+041"}"#).is_err());
    }

    #[test]
    fn gov02_g1_placement_permits_mechanism_edges_confined_graft_and_lab_helpers() {
        use crate::placement::{
            PlacementBoundaryManifest, SourceFileUnit, TargetPlacementUnit,
            check_workspace_placement,
        };
        use std::collections::BTreeSet;

        let manifest = PlacementBoundaryManifest::canonical_g1();
        let deps = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_owned()).collect()
        };

        let units = vec![
            // Positive control 1: Nucleus mechanism crate with authorized modules & #[cfg(test)] helper
            TargetPlacementUnit {
                package: "fos-nucleus-region".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_nucleus_region".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "x86_64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&[
                    "fos_frame_sync",
                    "fos_nucleus_collections",
                    "fos_nucleus_object",
                ]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/nucleus/fos-nucleus-region/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: r#"
                        #![no_std]
                        pub mod bootfs;
                        pub mod channel;
                        pub mod containment;
                        pub mod gateway;
                        pub mod vfs;
                        use fos_frame_sync::AllocBudget;
                        use fos_nucleus_object::ObjectManager;
                        #[cfg(test)]
                        mod tests {
                            use std::vec::Vec;
                            pub fn helper() -> Vec<u8> { Vec::new() }
                        }
                    "#
                    .to_owned(),
                }],
            },
            // Positive control 2: Boot EFI linking only authorized Nucleus mechanism endpoints
            TargetPlacementUnit {
                package: "fos-boot".to_owned(),
                target_kind: "bin".to_owned(),
                target_name: "fos-boot".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "aarch64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_frame_api", "fos_nucleus_region"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-boot/src/nucleus.rs".to_owned(),
                    module_path: "crate::nucleus".to_owned(),
                    source: r#"
                        use fos_frame_api::trap::UserEntry;
                        use fos_nucleus_region::bootfs::BootfsArchive;
                        use fos_nucleus_region::gateway::GatewayDispatcher;
                    "#
                    .to_owned(),
                }],
            },
            // Positive control 3: Confined Graft using ONLY core + fos-nucleus-cap-api (instance arena)
            TargetPlacementUnit {
                package: "fos-graft-core".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_graft_core".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "x86_64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_nucleus_cap_api"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/graft/fos-graft-core/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: r#"
                        #![no_std]
                        use core::result::Result;
                        use fos_nucleus_cap_api::{CapHandle, ZoneArena};
                        pub fn dispatch(h: CapHandle, _a: &mut ZoneArena) -> Result<u64, u32> {
                            Ok(h.raw())
                        }
                    "#
                    .to_owned(),
                }],
            },
            // Positive control 4: Service re-exporting only a declared service-layer dependency
            TargetPlacementUnit {
                package: "wardend".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "wardend".to_owned(),
                embedding: "Hosted".to_owned(),
                target_triple: "host".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_sdk", "fos_net_proto"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/services/wardend/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: r#"
                        pub use fos_sdk::Cx;
                        use fos_net_proto::EthHeader;
                    "#
                    .to_owned(),
                }],
            },
            // Positive control 5: Lab-only helper composing kernel mechanism + service + fos-reference
            TargetPlacementUnit {
                package: "fos-lab".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_lab".to_owned(),
                embedding: "Simulated".to_owned(),
                target_triple: "host".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_nucleus_region", "wardend", "fos_reference"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/lab/fos-lab/src/model_adapter.rs".to_owned(),
                    module_path: "crate::model_adapter".to_owned(),
                    source: r#"
                        use fos_nucleus_region::gateway::GatewayDispatcher;
                        use wardend::Cx;
                        use fos_reference::Model;
                    "#
                    .to_owned(),
                }],
            },
        ];

        let report = check_workspace_placement(&manifest, &units);
        assert!(
            report.passed(),
            "clean positive controls failed: {:?}",
            report.findings
        );
        assert_eq!(report.targets_scanned, 5);
        assert_eq!(report.authorized_mechanism_modules, 5);
        assert_eq!(report.misplaced_service_modules, 0);
        assert_eq!(report.misplaced_graft_modules, 0);
        assert_eq!(report.misplaced_lab_modules, 0);
        assert!(report.to_json().contains("\"status\": \"passed\""));

        // Manifest TOML parser accepts valid independent policy and rejects duplicates/empty.
        let custom_toml = r#"
[[kernel_package]]
package = "fos-nucleus-region"
authorized_modules = ["channel", "gateway"]

[[service_module]]
module = "warden"
owner = "wardend"

[graft]
authorized_crates = ["core", "fos-nucleus-cap-api"]
"#;
        let parsed = PlacementBoundaryManifest::parse_toml(custom_toml).unwrap();
        assert!(
            parsed
                .authorized_graft_crates
                .contains("fos_nucleus_cap_api")
        );
        assert!(PlacementBoundaryManifest::parse_toml("").is_err());
    }

    #[test]
    fn gov02_g1_placement_catches_same_crate_policy_graft_and_target_only_bypasses() {
        use crate::placement::{
            PlacementBoundaryManifest, PlacementReason, SourceFileUnit, TargetPlacementUnit,
            check_workspace_placement,
        };
        use std::collections::BTreeSet;

        let manifest = PlacementBoundaryManifest::canonical_g1();
        let deps = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_owned()).collect()
        };

        // 1. Same-crate policy module (`warden`), unreviewed custom policy (`billing_policy`),
        //    Graft (`graft_tier0`), and lab harness (`model_adapter`) inside fos-nucleus-region
        //    even though Cargo metadata shows ZERO forbidden cross-crate edges.
        let kernel_unit = TargetPlacementUnit {
            package: "fos-nucleus-region".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_nucleus_region".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_frame_sync", "fos_nucleus_object"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/nucleus/fos-nucleus-region/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    pub mod channel;
                    pub mod warden;
                    pub mod billing_policy;
                    pub mod graft_tier0;
                    pub mod model_adapter;
                    #[cfg(target_arch = "x86_64")]
                    mod x86_policy_helper {
                        pub fn sneak() {}
                    }
                    #[cfg(any(target_arch = "aarch64", test))]
                    mod sneaky_arm64_or_test {
                        pub fn sneak2() {}
                    }
                "#
                .to_owned(),
            }],
        };
        let rep = check_workspace_placement(&manifest, &[kernel_unit]);
        assert!(!rep.passed());
        let reasons: Vec<(PlacementReason, &str)> = rep
            .findings
            .iter()
            .map(|f| (f.reason, f.edge.as_str()))
            .collect();
        assert!(reasons.contains(&(
            PlacementReason::SameCratePolicyBypass,
            "fos-nucleus-region::warden"
        )));
        assert!(reasons.contains(&(
            PlacementReason::UnauthorizedKernelModule,
            "fos-nucleus-region::billing_policy"
        )));
        assert!(reasons.contains(&(
            PlacementReason::GraftInKernelCrate,
            "fos-nucleus-region::graft_tier0"
        )));
        assert!(reasons.contains(&(
            PlacementReason::LabHelperInProduction,
            "fos-nucleus-region::model_adapter"
        )));
        assert!(reasons.contains(&(
            PlacementReason::TargetOnlyHelperBypass,
            "fos-nucleus-region::x86_policy_helper"
        )));
        assert!(reasons.contains(&(
            PlacementReason::TargetOnlyHelperBypass,
            "fos-nucleus-region::sneaky_arm64_or_test"
        )));
        assert_eq!(rep.authorized_mechanism_modules, 1);
        assert_eq!(rep.misplaced_service_modules, 1);
        assert_eq!(rep.misplaced_graft_modules, 1);
        assert_eq!(rep.misplaced_lab_modules, 1);

        // 2. Kernel boot crate importing a misplaced policy module from sibling kernel crate.
        let boot_unit = TargetPlacementUnit {
            package: "fos-boot".to_owned(),
            target_kind: "bin".to_owned(),
            target_name: "fos-boot".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_nucleus_region"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/frame/fos-boot/src/nucleus.rs".to_owned(),
                module_path: "crate::nucleus".to_owned(),
                source: "use fos_nucleus_region::warden::Decision;\n".to_owned(),
            }],
        };
        let boot_rep = check_workspace_placement(&manifest, &[boot_unit]);
        assert_eq!(
            boot_rep.first_finding().unwrap().reason,
            PlacementReason::SameCratePolicyBypass
        );
        assert_eq!(boot_rep.first_finding().unwrap().owner, "wardend");

        // 3. Graft renamed import of private kernel state + extern crate alias + inline path + ambient alloc.
        let graft_unit = TargetPlacementUnit {
            package: "fos-graft-core".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_graft_core".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_nucleus_cap_api"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/graft/fos-graft-core/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    extern crate alloc;
                    extern crate fos_frame_mm as phys_alias;
                    use fos_nucleus_region::RegionRuntime as CapFacade;
                    pub fn bad() {
                        let _ = ::fos_nucleus_object::ObjectManager::new();
                        let _ = alloc::vec::Vec::<u8>::new();
                        let _ = phys_alias::alloc_frame();
                    }
                "#
                .to_owned(),
            }],
        };
        let graft_rep = check_workspace_placement(&manifest, &[graft_unit]);
        assert!(!graft_rep.passed());
        assert!(
            graft_rep
                .findings
                .iter()
                .any(|f| f.reason == PlacementReason::GraftAmbientAllocation)
        );
        assert!(graft_rep.findings.iter().any(|f| {
            f.reason == PlacementReason::GraftPrivateKernelImport
                && f.edge.contains("fos_nucleus_region::RegionRuntime")
        }));
        assert!(graft_rep.findings.iter().any(|f| {
            f.reason == PlacementReason::GraftPrivateKernelImport && f.edge.contains("fos_frame_mm")
        }));
        assert!(graft_rep.findings.iter().any(|f| {
            f.reason == PlacementReason::GraftPrivateKernelImport
                && f.edge.contains("fos_nucleus_object::ObjectManager")
        }));

        // 4. Nested cfg(all(any(..., test, ...))), quoted `,test,`, inner `#![cfg(...)]` scope
        //    pop imbalance, cfg_if!, standard expression macros, and `core::include!` cannot
        //    hide unauthorized modules or private kernel/alloc paths.
        let evasion_kernel = TargetPlacementUnit {
            package: "fos-nucleus-region".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_nucleus_region".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_frame_sync", "fos_nucleus_object"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/nucleus/fos-nucleus-region/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    #[cfg(all(any(target_arch = "x86_64", test, unix)))]
                    mod sneaky_all_any_test { pub fn a() {} }
                    #[cfg(all(feature = "a,test,b"))]
                    mod sneaky_quoted_test { pub fn b() {} }
                    #[cfg(test)]
                    mod legit_test_mod {
                        #![cfg(unix)]
                        fn inner() {}
                    }
                    pub mod after_inner_attr_policy;
                    cfg_if! {
                        if #[cfg(target_arch = "x86_64")] {
                            pub mod warden;
                        }
                    }
                "#
                .to_owned(),
            }],
        };
        let evasion_k_rep = check_workspace_placement(&manifest, &[evasion_kernel]);
        assert!(!evasion_k_rep.passed());
        let k_edges: Vec<&str> = evasion_k_rep
            .findings
            .iter()
            .map(|f| f.edge.as_str())
            .collect();
        assert!(k_edges.contains(&"fos-nucleus-region::sneaky_all_any_test"));
        assert!(k_edges.contains(&"fos-nucleus-region::sneaky_quoted_test"));
        assert!(k_edges.contains(&"fos-nucleus-region::after_inner_attr_policy"));
        assert!(k_edges.contains(&"fos-nucleus-region::warden"));

        let evasion_graft = TargetPlacementUnit {
            package: "fos-graft-core".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_graft_core".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_nucleus_cap_api"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/graft/fos-graft-core/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    pub fn sneaky() {
                        let _ = vec![alloc::vec::Vec::<u8>::new()];
                        assert_eq!(::fos_nucleus_object::ObjectManager::new().count(), 0);
                        core::include!("hidden_core.rs");
                    }
                "#
                .to_owned(),
            }],
        };
        let evasion_g_rep = check_workspace_placement(&manifest, &[evasion_graft]);
        assert!(!evasion_g_rep.passed());
        assert!(
            evasion_g_rep
                .findings
                .iter()
                .any(|f| f.reason == PlacementReason::GraftAmbientAllocation)
        );
        assert!(evasion_g_rep.findings.iter().any(|f| {
            f.reason == PlacementReason::GraftPrivateKernelImport
                && f.edge.contains("fos_nucleus_object::ObjectManager")
        }));
        assert!(evasion_g_rep.findings.iter().any(|f| {
            f.reason == PlacementReason::MacroBypassImport
                && f.edge.contains("include!(hidden_core.rs)")
        }));
    }

    #[test]
    fn gov02_g1_placement_catches_transitive_macro_and_service_undeclared_reexports() {
        use crate::placement::{
            PlacementBoundaryManifest, PlacementReason, SourceFileUnit, TargetPlacementUnit,
            check_workspace_placement,
        };
        use std::collections::BTreeSet;

        let manifest = PlacementBoundaryManifest::canonical_g1();
        let deps = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_owned()).collect()
        };

        // 1. Transitive intra-crate and cross-crate re-export smuggling into Graft & Service.
        let helper_svc = TargetPlacementUnit {
            package: "fos-svc-helper".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_svc_helper".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_sdk"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/fos-svc-helper/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: "pub use fos_nucleus_object::ObjectManager as LeakedObj;\n".to_owned(),
            }],
        };
        let consumer_svc = TargetPlacementUnit {
            package: "wardend".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "wardend".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_sdk", "fos_svc_helper"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/wardend/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    pub use fos_svc_helper::LeakedObj;
                    pub use undeclared_secret_crate::Api;
                    macro_rules! reexp { ($c:ident) => { pub use $c::Token; }; }
                    reexp!(stealth_undeclared);
                "#
                .to_owned(),
            }],
        };
        let graft_transitive = TargetPlacementUnit {
            package: "fos-graft-net".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_graft_net".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_nucleus_cap_api"]),
            files: vec![
                SourceFileUnit {
                    rel_path: "crates/graft/fos-graft-net/src/bridge.rs".to_owned(),
                    module_path: "crate::bridge".to_owned(),
                    source: "pub use fos_nucleus_region::RegionRuntime as HiddenRt;\n".to_owned(),
                },
                SourceFileUnit {
                    rel_path: "crates/graft/fos-graft-net/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: r#"
                        mod bridge;
                        use bridge::HiddenRt as Sneaky;
                        macro_rules! hide { ($c:ident, $t:ident) => { use $c::$t; }; }
                        hide!(fos_nucleus_object, ObjectManager);
                        include!("hidden_escape.rs");
                    "#
                    .to_owned(),
                },
            ],
        };

        let rep =
            check_workspace_placement(&manifest, &[helper_svc, consumer_svc, graft_transitive]);
        assert!(!rep.passed());
        // Helper service direct forbidden re-export
        assert!(rep.findings.iter().any(|f| {
            f.package == "fos-svc-helper" && f.reason == PlacementReason::ForbiddenServiceReexport
        }));
        // Consumer service caught BOTH transitive leaked kernel re-export AND undeclared dependency AND macro re-export!
        assert!(rep.findings.iter().any(|f| {
            f.package == "wardend"
                && f.reason == PlacementReason::ForbiddenServiceReexport
                && f.edge.contains("fos_nucleus_object::ObjectManager")
        }));
        assert!(rep.findings.iter().any(|f| {
            f.package == "wardend"
                && f.reason == PlacementReason::ServiceUndeclaredDependency
                && f.edge.contains("undeclared_secret_crate")
        }));
        assert!(rep.findings.iter().any(|f| {
            f.package == "wardend"
                && f.reason == PlacementReason::MacroBypassImport
                && f.edge.contains("stealth_undeclared")
        }));
        // Graft caught transitive intra-crate import + macro_rules smuggling + include! bypass
        assert!(rep.findings.iter().any(|f| {
            f.package == "fos-graft-net"
                && f.file.ends_with("lib.rs")
                && f.reason == PlacementReason::GraftPrivateKernelImport
                && f.edge.contains("via bridge::HiddenRt")
        }));
        assert!(rep.findings.iter().any(|f| {
            f.package == "fos-graft-net"
                && f.reason == PlacementReason::MacroBypassImport
                && f.edge.contains("hide!(fos_nucleus_object)")
        }));
        assert!(rep.findings.iter().any(|f| {
            f.package == "fos-graft-net"
                && f.reason == PlacementReason::MacroBypassImport
                && f.edge.contains("include!(hidden_escape.rs)")
        }));

        // 2. Post-expansion (`expanded = true`, as emitted by `rustc -Zunpretty=expanded`) catches
        //    macro-generated renamed import cleanly as a concrete GraftPrivateKernelImport.
        let expanded_graft = TargetPlacementUnit {
            package: "fos-graft-exec".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_graft_exec".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "aarch64-unknown-uefi".to_owned(),
            expanded: true,
            declared_deps: deps(&["fos_nucleus_cap_api"]),
            files: vec![SourceFileUnit {
                rel_path: "expanded/fos-graft-exec.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: "pub use ::fos_nucleus_object::ObjectManager as GeneratedCap;\n".to_owned(),
            }],
        };
        let exp_rep = check_workspace_placement(&manifest, &[expanded_graft]);
        assert_eq!(
            exp_rep.first_finding().unwrap().reason,
            PlacementReason::GraftPrivateKernelImport
        );

        // 2b. Deeply nested scannable macro (> MAX_MACRO_SCAN_DEPTH = 32) MUST fail closed
        //     instead of silently skipping forbidden crate references inside the nested payload.
        let mut deep_src = "use fos_nucleus_object::ObjectManager;\n".to_owned();
        for _ in 0..34 {
            deep_src = format!("cfg_if! {{ if #[cfg(all())] {{ {deep_src} }} }}");
        }
        let deep_graft = TargetPlacementUnit {
            package: "fos-graft-exec".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_graft_exec".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "aarch64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_nucleus_cap_api"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/graft/fos-graft-exec/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: deep_src,
            }],
        };
        let deep_rep = check_workspace_placement(&manifest, &[deep_graft]);
        assert!(
            !deep_rep.passed(),
            "deeply nested cfg_if! hiding fos_nucleus_object must fail closed"
        );
        assert!(
            deep_rep.findings.iter().any(|f| {
                f.reason == PlacementReason::MacroBypassImport
                    && f.edge.contains("fos_nucleus_object")
            }),
            "expected MacroBypassImport for deeply nested cfg_if!, got: {:?}",
            deep_rep.findings
        );

        // 3. Paired local-name vs forbidden-reexport resolution (`fos-4nq6a` / `fos-fg56r`):
        //    (a) Function-local `use layout::*;` inside `smp.rs` MUST NOT poison `use crate::smp::{STACK_SHIFT, layout}`
        //        or `layout::IDTR` in sibling `hw.rs`.
        let smp_clean = TargetPlacementUnit {
            package: "fos-frame-x86_64".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_frame_x86_64".to_owned(),
            embedding: "Native".to_owned(),
            target_triple: "x86_64-unknown-uefi".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_frame_api"]),
            files: vec![
                SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-x86_64/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: "pub mod hw;\npub mod smp;\n".to_owned(),
                },
                SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-x86_64/src/smp.rs".to_owned(),
                    module_path: "crate::smp".to_owned(),
                    source: r#"
                        pub const STACK_SHIFT: u32 = 12;
                        pub mod layout { pub const IDTR: usize = 0x128; }
                        pub fn fill_page() -> usize { use layout::*; IDTR }
                    "#
                    .to_owned(),
                },
                SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-x86_64/src/hw.rs".to_owned(),
                    module_path: "crate::hw".to_owned(),
                    source: r#"
                        use crate::smp;
                        mod ap_start {
                            use crate::smp::{STACK_SHIFT, layout};
                            pub fn probe() -> usize { layout::IDTR + STACK_SHIFT as usize }
                        }
                        pub fn call() -> usize { smp::fill_page() }
                    "#
                    .to_owned(),
                },
            ],
        };
        let smp_rep = check_workspace_placement(&manifest, &[smp_clean]);
        assert!(
            smp_rep.passed(),
            "local smp/layout items must not trigger TransitiveForbiddenImport: {:?}",
            smp_rep.findings
        );

        //    (b) Function-local `use Op::*;` (imported enum or local enum) in parent module
        //        MUST NOT misattribute `super::{Stop, draw}` in a child module to external `Op`.
        let lab_super_clean = TargetPlacementUnit {
            package: "fos-lab".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_lab".to_owned(),
            embedding: "Simulated".to_owned(),
            target_triple: "host".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_reference"]),
            files: vec![
                SourceFileUnit {
                    rel_path: "crates/lab/fos-lab/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: r#"
                        pub mod cpu;
                        use fos_reference::Op;
                        enum LocalOp { A, B }
                        pub fn step() { use Op::*; use LocalOp::*; }
                    "#
                    .to_owned(),
                },
                SourceFileUnit {
                    rel_path: "crates/lab/fos-lab/src/cpu/mod.rs".to_owned(),
                    module_path: "crate::cpu".to_owned(),
                    source: "pub mod scheduler;\npub struct Stop;\npub fn draw() {}\n".to_owned(),
                },
                SourceFileUnit {
                    rel_path: "crates/lab/fos-lab/src/cpu/scheduler.rs".to_owned(),
                    module_path: "crate::cpu::scheduler".to_owned(),
                    source: "use super::{Stop, draw};\npub fn run() { draw(); }\n".to_owned(),
                },
            ],
        };
        let lab_rep = check_workspace_placement(&manifest, &[lab_super_clean]);
        assert!(
            lab_rep.passed(),
            "super:: imports must not be misattributed to Op: {:?}",
            lab_rep.findings
        );

        //    (c) Mixed glob + local shadowing + `#[cfg(test)]` non-shadowing + parent private `super::`
        //        and block-local alias containment.
        let mixed_helper = TargetPlacementUnit {
            package: "fos-svc-helper".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "fos_svc_helper".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_sdk"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/fos-svc-helper/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    pub use fos_nucleus_object::*;
                    pub struct SafeApi;
                    #[cfg(test)]
                    pub struct ObjectManager;
                "#
                .to_owned(),
            }],
        };
        let mixed_consumer = TargetPlacementUnit {
            package: "wardend".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "wardend".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            expanded: false,
            declared_deps: deps(&["fos_sdk", "fos_svc_helper"]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/wardend/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: r#"
                    use fos_svc_helper::SafeApi;
                    use fos_svc_helper::ObjectManager;
                    mod parent {
                        use fos_nucleus_object as hidden;
                        mod child {
                            use super::hidden::RegionCap;
                        }
                    }
                    pub fn bad_block() {
                        use fos_nucleus_object as blk_h;
                        let _ = blk_h::Cap::new();
                    }
                    pub fn clean_sibling() {
                        let _ = blk_h::local_ok();
                    }
                "#
                .to_owned(),
            }],
        };
        let mixed_rep = check_workspace_placement(&manifest, &[mixed_helper, mixed_consumer]);
        let w_findings: Vec<_> = mixed_rep
            .findings
            .iter()
            .filter(|f| f.package == "wardend")
            .collect();
        // `SafeApi` is locally defined in `fos-svc-helper` and shadows the glob -> MUST NOT fire.
        assert!(
            !w_findings.iter().any(|f| f.edge.contains("SafeApi")),
            "local SafeApi must shadow cross-crate glob: {w_findings:?}"
        );
        // `ObjectManager` only had a `#[cfg(test)]` shadow -> production import MUST STILL fire!
        assert!(
            w_findings.iter().any(|f| {
                f.reason == PlacementReason::TransitiveForbiddenImport
                    && f.edge.contains("fos_nucleus_object::ObjectManager")
            }),
            "cfg(test) item must not shadow production glob re-export: {w_findings:?}"
        );
        // Descendant `super::hidden::RegionCap` sees parent's private `use` -> MUST fire!
        assert!(
            w_findings.iter().any(|f| {
                f.reason == PlacementReason::TransitiveForbiddenImport
                    && f.edge.contains("via super::hidden::RegionCap")
            }),
            "child super:: import of parent private alias must fire: {w_findings:?}"
        );
        // Block-local alias fires inside `bad_block` and MUST NOT leak to `clean_sibling`!
        assert!(
            w_findings
                .iter()
                .any(|f| f.edge.contains("fos_nucleus_object::Cap::new")),
            "block-local alias must resolve inside declaring block: {w_findings:?}"
        );
        assert!(
            !w_findings.iter().any(|f| f.edge.contains("local_ok")),
            "block-local alias must not leak to sibling function: {w_findings:?}"
        );
    }

    #[test]
    fn gov02_g1_reviewed_frame_modules_and_target_specific_init_program_ownership() {
        use crate::placement::{
            PlacementBoundaryManifest, PlacementReason, SourceFileUnit, TargetPlacementUnit,
            check_workspace_placement,
        };
        use std::collections::BTreeSet;

        let manifest = PlacementBoundaryManifest::canonical_g1();
        let deps = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_owned()).collect()
        };

        // 1. Permitted Frame/Boot endpoints (`cold`, `acpi`, `smp`, `topology`) pass with zero findings.
        let frame_units = vec![
            TargetPlacementUnit {
                package: "fos-boot".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_boot".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "x86_64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_frame_api", "fos_nucleus_region"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-boot/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: "pub mod boot_info;\npub mod cold;\npub mod nucleus;\nuse fos_nucleus_region::gateway::GatewayDispatcher;\n".to_owned(),
                }],
            },
            TargetPlacementUnit {
                package: "fos-frame-api".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_frame_api".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "x86_64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&[]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-api/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: "pub mod acpi;\npub mod mm;\npub mod smp;\npub mod time;\npub mod trap;\n".to_owned(),
                }],
            },
            TargetPlacementUnit {
                package: "fos-frame-x86_64".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_frame_x86_64".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "x86_64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_frame_api"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-x86_64/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: "pub mod acpi;\npub mod smp;\npub mod topology;\n".to_owned(),
                }],
            },
            TargetPlacementUnit {
                package: "fos-frame-aarch64".to_owned(),
                target_kind: "lib".to_owned(),
                target_name: "fos_frame_aarch64".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: "aarch64-unknown-uefi".to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_frame_api"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-frame-aarch64/src/lib.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: "pub mod smp;\npub mod topology;\n".to_owned(),
                }],
            },
        ];
        let clean_rep = check_workspace_placement(&manifest, &frame_units);
        assert!(
            clean_rep.passed(),
            "reviewed Frame/Boot modules failed: {:?}",
            clean_rep.findings
        );

        // 2. Both target-specific `fos-boot::init_program` modules remain REJECTED under canonical_g1()
        //    with independently reviewed owner `init` (never silently exempted by architecture #[cfg]).
        let init_prog_src = r#"
            #[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
            mod init_program { pub fn x86_blob() {} }
            #[cfg(all(target_os = "uefi", target_arch = "aarch64"))]
            mod init_program { pub fn arm_blob() {} }
        "#;
        for triple in ["x86_64-unknown-uefi", "aarch64-unknown-uefi"] {
            let boot_bin = TargetPlacementUnit {
                package: "fos-boot".to_owned(),
                target_kind: "bin".to_owned(),
                target_name: "fos-boot".to_owned(),
                embedding: "Native".to_owned(),
                target_triple: triple.to_owned(),
                expanded: false,
                declared_deps: deps(&["fos_frame_api", "fos_nucleus_region"]),
                files: vec![SourceFileUnit {
                    rel_path: "crates/frame/fos-boot/src/main.rs".to_owned(),
                    module_path: "crate".to_owned(),
                    source: init_prog_src.to_owned(),
                }],
            };
            let rep = check_workspace_placement(&manifest, &[boot_bin]);
            assert!(!rep.passed(), "init_program must fail on {triple}");
            assert_eq!(rep.misplaced_service_modules, 0);
            assert_eq!(rep.findings.len(), 2);
            assert!(rep.findings.iter().all(|f| {
                f.reason == PlacementReason::TargetOnlyHelperBypass
                    && f.edge == "fos-boot::init_program"
                    && f.owner == "init"
            }));
        }

        // 3. TOML manifest parser supports `[[reviewed_target_module]]` and rejects contradictory entries.
        let valid_toml = r#"
[[kernel_package]]
package = "fos-boot"
authorized_modules = ["boot_info", "cold"]

[[reviewed_target_module]]
package = "fos-boot"
module = "init_program"
owner = "init"
"#;
        let parsed = PlacementBoundaryManifest::parse_toml(valid_toml).unwrap();
        assert_eq!(
            parsed
                .reviewed_target_module_owners
                .get(&("fos-boot".to_owned(), "init_program".to_owned()))
                .map(String::as_str),
            Some("init")
        );

        let contradictory_toml = r#"
[[kernel_package]]
package = "fos-boot"
authorized_modules = ["init_program"]

[[reviewed_target_module]]
package = "fos-boot"
module = "init_program"
owner = "init"
"#;
        assert!(PlacementBoundaryManifest::parse_toml(contradictory_toml).is_err());
    }

    #[test]
    fn sta01_perf_ledger_accepts_hosted_pl_effect_and_rejects_promotion_or_missing_barriers() {
        use crate::registries::{RegistryGroup, RegistryReason, check_perf_ledger_text};

        let valid = r#"
schema = 1

[[entries]]
id = "PL-effect"
subsystem = "STA.01"
embedding = "Hosted"
commit = "a97acb577f8109d61d7b171a4a9481faed81e308"
host = "darwin-arm64"
filesystem = "apfs"
durability_class = "Sync"
batch_size = 1
flush_interval_ms = 0
durability_barriers = 2
samples = 32
p50_us = 4100
p95_us = 6200
p99_us = 7900
throughput_ops_s = 230
fixture = "hosted-plane:witness-bench:samples=32:batch=1"
replay_cmd = "hosted-plane witness-bench --profile <tmp> --samples 32 --batch-size 1"
linux_ratio_claimed = false
incumbent = "none"
notes = "Hosted Sync two-barrier witness append with MMR frontier and dual-slot commit; no Linux comparison claimed."
"#;
        let rep = check_perf_ledger_text(valid).expect("valid hosted PL-effect passes");
        assert_eq!(rep.rows, 1);
        assert_eq!(rep.hosted, 1);
        assert_eq!(rep.native, 0);

        // Hosted row must NEVER claim a Linux comparison ratio.
        let promoted = valid
            .replace("linux_ratio_claimed = false", "linux_ratio_claimed = true")
            .replace("incumbent = \"none\"", "incumbent = \"linux-6.12-ext4\"");
        let err = check_perf_ledger_text(&promoted).expect_err("reject hosted linux ratio claim");
        assert_eq!(err.group, RegistryGroup::PerfLedger);
        assert_eq!(err.reason, RegistryReason::EmbeddingMismatch);

        // Sync row with fewer than 2 durability barriers must fail.
        let one_barrier = valid.replace("durability_barriers = 2", "durability_barriers = 1");
        let err = check_perf_ledger_text(&one_barrier).expect_err("reject single-barrier sync");
        assert_eq!(err.reason, RegistryReason::InvalidPerfLedgerRow);

        // Inverted percentiles must fail.
        let inverted = valid.replace("p50_us = 4100", "p50_us = 9000");
        let err = check_perf_ledger_text(&inverted).expect_err("reject inverted percentiles");
        assert_eq!(err.reason, RegistryReason::InvalidPerfLedgerRow);

        // Native row claiming Linux ratio without >= 6 ABBA blocks must fail.
        let thin_native = format!(
            "{}\nab_blocks = 3\n",
            valid
                .replace("embedding = \"Hosted\"", "embedding = \"Native\"")
                .replace("linux_ratio_claimed = false", "linux_ratio_claimed = true")
                .replace("incumbent = \"none\"", "incumbent = \"linux-6.12\"")
        );
        let err = check_perf_ledger_text(&thin_native).expect_err("reject <6 ABBA blocks");
        assert_eq!(err.reason, RegistryReason::InvalidPerfLedgerRow);

        // With six blocks a Native row passes if its ratio, interval and control agree.
        let compared = format!(
            "{}candidate_ps = 4200000\nincumbent_ps = 100000\nratio_milli = 42003\n\
             ratio_low_milli = 40100\nratio_high_milli = 43900\ncontrol_milli = 1012\n",
            thin_native.replace("ab_blocks = 3", "ab_blocks = 6")
        );
        let rep = check_perf_ledger_text(&compared).expect("valid comparison passes");
        assert_eq!((rep.rows, rep.native), (1, 1));
        for (right, wrong) in [
            ("ab_blocks = 6", "ab_blocks = 5"),
            ("incumbent = \"linux-6.12\"", "incumbent = \"none\""),
            // A ratio that the two costs do not have, in either direction.
            ("ratio_milli = 42003", "ratio_milli = 40200"),
            ("candidate_ps = 4200000", "candidate_ps = 4100000"),
            ("incumbent_ps = 100000", "incumbent_ps = 0"),
            // An interval beside its ratio, and one with its ends swapped.
            ("ratio_low_milli = 40100", "ratio_low_milli = 42500"),
            ("ratio_high_milli = 43900", "ratio_high_milli = 41000"),
            // Two guests that do not run at the same speed.
            ("control_milli = 1012", "control_milli = 1051"),
            ("control_milli = 1012", "control_milli = 949"),
            // Each part is needed.
            ("candidate_ps = 4200000\n", ""),
            ("incumbent_ps = 100000\n", ""),
            ("ratio_milli = 42003\n", ""),
            ("ratio_low_milli = 40100\n", ""),
            ("ratio_high_milli = 43900\n", ""),
            ("control_milli = 1012\n", ""),
        ] {
            assert_eq!(compared.matches(right).count(), 1, "{right}");
            let err = check_perf_ledger_text(&compared.replace(right, wrong))
                .expect_err("reject a comparison that does not hold");
            assert_eq!(
                err.reason,
                RegistryReason::InvalidPerfLedgerRow,
                "{right} -> {wrong}"
            );
        }

        // A row that claims no ratio must not carry one either (including ab_blocks).
        for extra in ["ratio_milli = 900\n", "ab_blocks = 6\n"] {
            let silent = format!("{valid}{extra}");
            let err = check_perf_ledger_text(&silent).expect_err("reject an unclaimed ratio");
            assert_eq!(err.reason, RegistryReason::InvalidPerfLedgerRow, "{extra}");
        }
        let extra_entry = format!("{valid}\n[[entry]]\nid = \"TYPO\"\n");
        assert_eq!(
            check_perf_ledger_text(&extra_entry).unwrap_err().reason,
            RegistryReason::UnsupportedSchema
        );

        // Live registries/perf_ledger.toml in the workspace must pass.
        let live_path = repo_root().join("registries/perf_ledger.toml");
        let live_text = fs::read_to_string(&live_path).expect("registries/perf_ledger.toml exists");
        let live_rep =
            check_perf_ledger_text(&live_text).expect("live registries/perf_ledger.toml passes");
        assert!(live_rep.rows >= 1);
        assert!(live_rep.hosted >= 1);
    }

    #[test]
    fn gov02_g1_invariants_appendix_c_derivation_seeded_liveness_and_missing_gate_controls() {
        use crate::registries::{
            APPENDIX_C_INVARIANTS, RegistryGroup, RegistryReason, check_invariants_for_gate,
            parse_appendix_c_invariants,
        };

        let root = repo_root();
        let plan_text =
            fs::read_to_string(root.join("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")).expect("plan");
        let inv_text =
            fs::read_to_string(root.join("registries/invariants.toml")).expect("invariants.toml");

        // 1. Live Appendix C parses cleanly to 57 rows and matches APPENDIX_C_INVARIANTS 1-to-1.
        let parsed = parse_appendix_c_invariants(&plan_text).expect("parse Appendix C");
        assert_eq!(parsed.len(), 57);
        assert_eq!(parsed.len(), APPENDIX_C_INVARIANTS.len());
        for &(id, class, owner, ext, gate) in APPENDIX_C_INVARIANTS {
            let row = parsed
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("missing {id} in live Appendix C"));
            assert_eq!(row.class, class, "{id} class");
            assert_eq!(row.owner, owner, "{id} owner");
            let exp_ext: Vec<String> = ext.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(row.extended_by, exp_ext, "{id} extended_by");
            assert_eq!(row.required_from, gate, "{id} gate");
        }

        let reader = |rel: &str| fs::read_to_string(root.join(rel)).ok();

        // 2. G0 verdicts do not change: 8 due, 8 live, 0 missing.
        let g0 = check_invariants_for_gate(&inv_text, Some(&plan_text), "G0", reader)
            .expect("G0 invariant gate must pass");
        assert_eq!(g0.total_registered, 57);
        assert_eq!(g0.due_count, 8);
        assert_eq!(g0.live_count, 8);
        assert!(g0.missing_by_owner.is_empty());

        // 3. G1 gate checks all 32 due invariants (8 G0 + 24 G1), verifies every live symbol and
        //    seeded violation on disk, and lists the 3 missing G1 checkers grouped by owner + bead.
        let g1 = check_invariants_for_gate(&inv_text, Some(&plan_text), "G1", reader)
            .expect("G1 registry structure passes and surfaces missing checkers");
        assert_eq!(g1.total_registered, 57);
        assert_eq!(g1.due_count, 32);
        assert_eq!(g1.live_count, 29);
        assert_eq!(
            g1.missing_by_owner.get("AGT.02").map(Vec::as_slice),
            Some(
                &[
                    ("FOS-INV-21".to_owned(), "fos-im684".to_owned()),
                    ("FOS-INV-38".to_owned(), "fos-im684".to_owned()),
                ][..]
            )
        );
        assert_eq!(
            g1.missing_by_owner.get("STO.10").map(Vec::as_slice),
            Some(&[("FOS-INV-17".to_owned(), "fos-3uj6m".to_owned())][..])
        );
        assert_eq!(g1.missing_by_owner.len(), 2);

        // 4. Dropped G1 row fails closed with MissingRequiredInvariant.
        let drop_marker = "[[invariants]]\nid = \"FOS-INV-19\"";
        let drop_start = inv_text.find(drop_marker).expect("FOS-INV-19 block");
        let drop_rest = &inv_text[drop_start + drop_marker.len()..];
        let next_off = drop_rest.find("\n[[invariants]]").expect("next block");
        let dropped_inv = format!("{}{}", &inv_text[..drop_start], &drop_rest[next_off + 1..]);
        let err = check_invariants_for_gate(&dropped_inv, Some(&plan_text), "G1", reader)
            .expect_err("dropped G1 row must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::MissingRequiredInvariant);

        // 5. Deriving from Appendix C catches an unmirrored new invariant row in the plan.
        let synthetic_plan = plan_text.replacen(
            "| FOS-INV-57 |",
            "| FOS-INV-58 | safety | Synthetic test invariant | Guard | Test | GOV.02 | G1 |\n| FOS-INV-57 |",
            1,
        );
        let err = check_invariants_for_gate(&inv_text, Some(&synthetic_plan), "G1", reader)
            .expect_err("unmirrored Appendix C row must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-58");
        assert_eq!(err.reason, RegistryReason::MissingRequiredInvariant);

        // 6. Wrong gate on a G1 row fails closed with InvalidStage.
        let wrong_gate = inv_text.replacen(
            "id = \"FOS-INV-19\"\nclass = \"safety\"\nowner = \"NUC.13\"\nextended_by = []\nrequired_from = \"G1\"",
            "id = \"FOS-INV-19\"\nclass = \"safety\"\nowner = \"NUC.13\"\nextended_by = []\nrequired_from = \"G2\"",
            1,
        );
        assert_ne!(wrong_gate, inv_text);
        let err = check_invariants_for_gate(&wrong_gate, Some(&plan_text), "G1", reader)
            .expect_err("wrong gate must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::InvalidStage);

        // 7. Renamed checker symbol (does not exist in checker_source) fails closed with UnknownChecker.
        let renamed_checker = inv_text.replacen(
            "CxManager::verify_attribution_completeness",
            "CxManager::verify_attribution_renamed_nonexistent",
            1,
        );
        assert_ne!(renamed_checker, inv_text);
        let err = check_invariants_for_gate(&renamed_checker, Some(&plan_text), "G1", reader)
            .expect_err("renamed checker must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::UnknownChecker);

        // 8. Checker that passes on its seeded violation is reported as not live (CheckerNotLive).
        let passing_seeded = inv_text.replacen(
            "seeded_violation = \"scripts/test_nuc13_e2e.py#nuc13-negative-controls\"\nseeded_violation_pass = false",
            "seeded_violation = \"scripts/test_nuc13_e2e.py#nuc13-negative-controls\"\nseeded_violation_pass = true",
            1,
        );
        assert_ne!(passing_seeded, inv_text);
        let err = check_invariants_for_gate(&passing_seeded, Some(&plan_text), "G1", reader)
            .expect_err("passing seeded violation must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::CheckerNotLive);

        // 9. Missing seeded violation test function in source file fails with CheckerNotLive.
        let bad_seeded_fn = inv_text.replacen(
            "fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root",
            "nonexistent_seeded_violation_fn",
            1,
        );
        assert_ne!(bad_seeded_fn, inv_text);
        let err = check_invariants_for_gate(&bad_seeded_fn, Some(&plan_text), "G1", reader)
            .expect_err("nonexistent seeded violation target must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-14");
        assert_eq!(err.reason, RegistryReason::CheckerNotLive);

        // 10. Missing checker without a bead link fails with MissingCheckerBead.
        let no_bead = inv_text.replacen("bead = \"fos-3uj6m\"\n", "", 1);
        assert_ne!(no_bead, inv_text);
        let err = check_invariants_for_gate(&no_bead, Some(&plan_text), "G1", reader)
            .expect_err("missing checker without bead must fail");
        assert_eq!(err.group, RegistryGroup::Invariants);
        assert_eq!(err.key, "FOS-INV-17");
        assert_eq!(err.reason, RegistryReason::MissingCheckerBead);

        // 11. Wave 11: truncated --plan cannot drop REQUIRED_G0_INVARIANTS, dead `use` import
        //     cannot satisfy checker definition, and commented Python/fn-ptr Rust seeded targets fail.
        let drop_g0_start = inv_text
            .find("[[invariants]]\nid = \"FOS-INV-01\"")
            .expect("FOS-INV-01 block");
        let drop_g0_next = inv_text[drop_g0_start + 10..]
            .find("\n[[invariants]]")
            .expect("next block")
            + 10;
        let without_inv01 = format!(
            "{}{}",
            &inv_text[..drop_g0_start],
            &inv_text[drop_g0_start + drop_g0_next + 1..]
        );
        let plan_without_inv01 = plan_text
            .lines()
            .filter(|line| !line.starts_with("| FOS-INV-01 |"))
            .collect::<Vec<_>>()
            .join("\n");
        let err =
            check_invariants_for_gate(&without_inv01, Some(&plan_without_inv01), "G0", reader)
                .expect_err("truncated plan dropping FOS-INV-01 must still fail");
        assert_eq!(err.key, "FOS-INV-01");
        assert_eq!(err.reason, RegistryReason::MissingRequiredInvariant);

        let dead_use_reader = |rel: &str| {
            if rel == "crates/nucleus/fos-nucleus-region/src/cx.rs" {
                Some("use foo::CxManager::verify_attribution_completeness;\n".to_owned())
            } else {
                reader(rel)
            }
        };
        let err = check_invariants_for_gate(&inv_text, Some(&plan_text), "G1", dead_use_reader)
            .expect_err("dead use import must not satisfy live checker symbol");
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::UnknownChecker);

        let commented_py_reader = |rel: &str| {
            if rel == "scripts/test_nuc13_e2e.py" {
                Some(
                    "# \"nuc13-negative-controls\"\n\"\"\" \"nuc13-negative-controls\" \"\"\"\n"
                        .to_owned(),
                )
            } else {
                reader(rel)
            }
        };
        let err = check_invariants_for_gate(&inv_text, Some(&plan_text), "G1", commented_py_reader)
            .expect_err("commented/docstring-only Python seeded target must fail");
        assert_eq!(err.key, "FOS-INV-19");
        assert_eq!(err.reason, RegistryReason::CheckerNotLive);

        // Non-#[test] helper and #[ignore]d #[test] in .rs must not satisfy seeded_violation.
        for bad_rs in [
            "fn fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root() {}\n",
            "#[test]\n#[ignore]\nfn fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root() {}\n",
            "#[ignore = \"disabled\"]\n#[test]\nfn fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root() {}\n",
        ] {
            let bad_rs_reader = |rel: &str| {
                if rel == "crates/nucleus/fos-nucleus-region/tests/sta01_mmr.rs" {
                    Some(bad_rs.to_owned())
                } else {
                    reader(rel)
                }
            };
            let err = check_invariants_for_gate(&inv_text, Some(&plan_text), "G1", bad_rs_reader)
                .expect_err("untested or ignored Rust seeded violation must fail");
            assert_eq!(err.key, "FOS-INV-14");
            assert_eq!(err.reason, RegistryReason::CheckerNotLive);
        }
    }

    #[test]
    fn gov05_g1_script_reachability_and_dispositions_enforces_imports_comments_orphans_and_overdue()
    {
        use crate::registries::{RegistryGroup, RegistryReason};
        use crate::scripts_gate::{
            ReachOrigin, check_script_dispositions, compute_script_reachability,
        };
        use std::collections::BTreeMap;

        // 1. Synthetic reachability walk:
        //    - exec string reaches test_exec.py
        //    - import-only reaches check_imported.py
        //    - Python # comment, Python docstring, Rust // & /* */ comments, and shell # comment
        //      MUST NOT count as reachability!
        let mut scripts = BTreeMap::new();
        scripts.insert(
            "scripts/check.sh".to_owned(),
            "#!/usr/bin/env bash\n# scripts/test_sh_comment.py\nexec python3 scripts/landing_gate.py\n"
                .to_owned(),
        );
        scripts.insert(
            "scripts/landing_gate.py".to_owned(),
            "\"\"\"Docstring naming scripts/test_doc_only.py\"\"\"\n# scripts/test_py_comment.py\nimport check_imported\nCMD = ['python3', 'scripts/test_exec.py']\n"
                .to_owned(),
        );
        scripts.insert(
            "scripts/test_exec.py".to_owned(),
            "print('ok')\n".to_owned(),
        );
        scripts.insert(
            "scripts/check_imported.py".to_owned(),
            "def helper():\n    return 1\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_py_comment.py".to_owned(),
            "print('comment only')\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_doc_only.py".to_owned(),
            "print('docstring only')\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_sh_comment.py".to_owned(),
            "print('sh comment only')\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_rust_comment.py".to_owned(),
            "print('rust comment only')\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_rust_exec.py".to_owned(),
            "print('rust exec')\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_orphan.py".to_owned(),
            "print('unreferenced')\n".to_owned(),
        );

        let mut rust_files = BTreeMap::new();
        rust_files.insert(
            "crates/lab/sample/tests/t.rs".to_owned(),
            "// scripts/test_rust_comment.py\n/* scripts/test_orphan.py */\nfn t() { let _ = \"scripts/test_rust_exec.py\"; }\n"
                .to_owned(),
        );

        let reached = compute_script_reachability(&scripts, &rust_files);
        assert_eq!(
            reached.get("scripts/test_exec.py"),
            Some(&ReachOrigin::Exec("scripts/landing_gate.py".to_owned()))
        );
        assert_eq!(
            reached.get("scripts/check_imported.py"),
            Some(&ReachOrigin::Import("scripts/landing_gate.py".to_owned()))
        );
        assert_eq!(
            reached.get("scripts/test_rust_exec.py"),
            Some(&ReachOrigin::RustCode(
                "crates/lab/sample/tests/t.rs".to_owned()
            ))
        );
        for unreached in [
            "scripts/test_py_comment.py",
            "scripts/test_doc_only.py",
            "scripts/test_sh_comment.py",
            "scripts/test_rust_comment.py",
            "scripts/test_orphan.py",
        ] {
            assert!(
                !reached.contains_key(unreached),
                "{unreached} must NOT be counted as reachable"
            );
        }

        // 2. Unreferenced script missing a disposition row fails closed.
        let disp_missing = r#"
schema = 1
[[scripts]]
path = "scripts/test_exec.py"
disposition = "gated"
owner = "GOV.05"
entry = "scripts/landing_gate.py"
"#;
        let err = check_script_dispositions(disp_missing, &scripts, &rust_files, "2026-12-21")
            .expect_err("unreferenced script must fail");
        assert_eq!(err.group, RegistryGroup::ScriptDispositions);
        assert_eq!(err.reason, RegistryReason::MissingScriptDisposition);

        // 3. Comment-only script marked "gated" fails with UnreachableGatedScript.
        let mut tiny_scripts = BTreeMap::new();
        tiny_scripts.insert(
            "scripts/landing_gate.py".to_owned(),
            "# scripts/test_comment_only.py\n".to_owned(),
        );
        tiny_scripts.insert(
            "scripts/test_comment_only.py".to_owned(),
            "pass\n".to_owned(),
        );
        let disp_comment_gated = r#"
schema = 1
[[scripts]]
path = "scripts/test_comment_only.py"
disposition = "gated"
owner = "GOV.05"
entry = "scripts/landing_gate.py"
"#;
        let err = check_script_dispositions(
            disp_comment_gated,
            &tiny_scripts,
            &BTreeMap::new(),
            "2026-12-21",
        )
        .expect_err("comment-only gated script must fail");
        assert_eq!(err.group, RegistryGroup::ScriptDispositions);
        assert_eq!(err.key, "scripts/test_comment_only.py");
        assert_eq!(err.reason, RegistryReason::UnreachableGatedScript);

        // 4. Scheduled script passes within cadence and reports overdue -> did-not-run past cadence.
        let disp_sched = r#"
schema = 1
[[scripts]]
path = "scripts/test_comment_only.py"
disposition = "scheduled"
owner = "GOV.05"
cadence_days = 7
last_pass_commit = "0000000000000000000000000000000000000001"
last_pass_date = "2026-12-10"
reason = "Scheduled weekly."
"#;
        let on_time =
            check_script_dispositions(disp_sched, &tiny_scripts, &BTreeMap::new(), "2026-12-17")
                .expect("within cadence passes");
        assert!(on_time.overdue_scheduled.is_empty());

        let overdue =
            check_script_dispositions(disp_sched, &tiny_scripts, &BTreeMap::new(), "2026-12-18")
                .expect("overdue surfaces cleanly for did-not-run");
        assert_eq!(overdue.overdue_scheduled.len(), 1);
        assert_eq!(
            overdue.overdue_scheduled[0].path,
            "scripts/test_comment_only.py"
        );
        assert_eq!(overdue.overdue_scheduled[0].age_days, 8);

        // 5. Live workspace registries/script_dispositions.toml reconciles every script.
        let root = repo_root();
        let live_disp = fs::read_to_string(root.join("registries/script_dispositions.toml"))
            .expect("read script_dispositions.toml");
        let mut live_scripts = BTreeMap::new();
        for entry in fs::read_dir(root.join("scripts")).expect("read scripts/") {
            let p = entry.expect("entry").path();
            if p.is_file() && matches!(p.extension().and_then(|s| s.to_str()), Some("py" | "sh")) {
                let name = p.file_name().unwrap().to_str().unwrap();
                live_scripts.insert(
                    format!("scripts/{name}"),
                    fs::read_to_string(&p).expect("read script"),
                );
            }
        }
        fn walk_rs(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
            for entry in fs::read_dir(dir).expect("read dir") {
                let p = entry.expect("entry").path();
                if p.is_dir() {
                    if p.file_name().and_then(|s| s.to_str()) != Some("target") {
                        walk_rs(base, &p, out);
                    }
                } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    let rel = p
                        .strip_prefix(base)
                        .unwrap()
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    out.insert(rel, fs::read_to_string(&p).expect("read rs"));
                }
            }
        }
        let mut live_rs = BTreeMap::new();
        walk_rs(&root, &root.join("crates"), &mut live_rs);
        let rep = check_script_dispositions(&live_disp, &live_scripts, &live_rs, "2026-12-22")
            .expect("live workspace script dispositions must pass");
        assert_eq!(rep.total, 170);
        assert_eq!(rep.gated, 128);
        assert_eq!(rep.scheduled, 34);
        assert_eq!(rep.superseded, 8);
        assert!(rep.overdue_scheduled.is_empty());
    }

    #[test]
    fn fos_gmu0o_3_1_boot_item_inventory_live_and_seeded_controls() {
        use crate::boot_inventory::{BootItemFindingKind, BootItemInventory, check_fos_boot_items};
        use crate::placement::SourceFileUnit;

        // 1. Live workspace registries/fos_boot_item_inventory.toml reconciles every
        //    non-test item in crates/frame/fos-boot/src/ with zero unclassified/stale/invalid
        //    entries while explicitly surfacing open misplaced ext4 (ffsd) and TCP/HTTP (netd)
        //    findings without calling the tree clean.
        let root = repo_root();
        let inv_raw = fs::read_to_string(root.join("registries/fos_boot_item_inventory.toml"))
            .expect("read registries/fos_boot_item_inventory.toml");
        let live_inv = BootItemInventory::parse_toml(&inv_raw)
            .expect("parse live fos_boot_item_inventory.toml");

        fn collect_boot_units(
            base: &Path,
            src_root: &Path,
            dir: &Path,
            out: &mut Vec<SourceFileUnit>,
        ) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .expect("read fos-boot src dir")
                .map(|e| e.expect("entry").path())
                .collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    collect_boot_units(base, src_root, &p, out);
                } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    let rel_path = p
                        .strip_prefix(base)
                        .unwrap()
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    let mut parts: Vec<String> = p
                        .strip_prefix(src_root)
                        .unwrap()
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect();
                    if let Some(last) = parts.last_mut()
                        && let Some(stem) = last.strip_suffix(".rs")
                    {
                        *last = stem.to_owned();
                    }
                    if matches!(
                        parts.last().map(String::as_str),
                        Some("mod" | "lib" | "main")
                    ) {
                        parts.pop();
                    }
                    let module_path = if parts.is_empty() {
                        "crate".to_owned()
                    } else {
                        format!("crate::{}", parts.join("::"))
                    };
                    out.push(SourceFileUnit {
                        rel_path,
                        module_path,
                        source: fs::read_to_string(&p).expect("read boot rs"),
                    });
                }
            }
        }

        let boot_src = root.join("crates/frame/fos-boot/src");
        let mut live_files = Vec::new();
        collect_boot_units(&root, &boot_src, &boot_src, &mut live_files);
        let live_triples = vec![
            "x86_64-unknown-uefi".to_owned(),
            "aarch64-unknown-uefi".to_owned(),
        ];
        let live_rep = check_fos_boot_items(&live_files, &live_inv, &live_triples);
        assert_eq!(
            live_rep.unclassified_items,
            0,
            "unexpected unclassified items: {:?}",
            live_rep
                .findings
                .iter()
                .filter(|f| f.kind == BootItemFindingKind::UnclassifiedItem)
                .take(10)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            live_rep.stale_entries,
            0,
            "unexpected stale entries: {:?}",
            live_rep
                .findings
                .iter()
                .filter(|f| f.kind == BootItemFindingKind::StaleInventoryEntry)
                .take(10)
                .collect::<Vec<_>>()
        );
        assert_eq!(live_rep.invalid_entries, 0);
        assert_eq!(live_rep.blocking_violations(), 0);
        assert!(live_rep.gate_usable());
        assert!(
            !live_rep.tree_is_clean(),
            "tree must not be called clean while misplaced service items remain in fos-boot"
        );
        assert!(live_rep.permitted_mechanism_items > 0);
        assert!(live_rep.open_misplaced_items > 0);
        assert!(
            live_rep
                .open_findings_by_owner
                .get("ffsd")
                .copied()
                .unwrap_or(0)
                > 0,
            "inventory must report in-file ext4 items owned by ffsd"
        );
        assert!(
            live_rep
                .open_findings_by_owner
                .get("netd")
                .copied()
                .unwrap_or(0)
                > 0,
            "inventory must report in-file TCP/HTTP items owned by netd"
        );
        assert!(
            live_rep.findings.iter().any(|f| {
                f.kind == BootItemFindingKind::MisplacedOpenItem
                    && f.owner == "ffsd"
                    && f.name == "EXT4_BLOCK_BYTES"
                    && f.removal_bead.as_deref() == Some("fos-gmu0o.3.5")
            }),
            "missing ffsd ext4 open finding"
        );
        assert!(
            live_rep.findings.iter().any(|f| {
                f.kind == BootItemFindingKind::MisplacedOpenItem
                    && f.owner == "netd"
                    && f.name == "tcp_echo_on_nic"
                    && f.removal_bead.as_deref() == Some("fos-gmu0o.3.6")
            }),
            "missing netd TCP open finding"
        );
        assert!(
            live_rep.findings.iter().any(|f| {
                f.kind == BootItemFindingKind::MisplacedOpenItem
                    && f.owner == "netd"
                    && f.name == "http_get_on_nic"
                    && f.removal_bead.as_deref() == Some("fos-gmu0o.3.6")
            }),
            "missing netd HTTP open finding"
        );
        // Permitted kernel mechanism items are never emitted as findings.
        assert!(
            !live_rep
                .findings
                .iter()
                .any(|f| f.name == "run_bsp_smp_sched" || f.name == "ap_smp_sched_worker")
        );

        // 2. Seeded controls on synthetic fos-boot files.
        let base_toml = r#"
[meta]
schema = "fos.boot.item_inventory.v1"
package = "fos-boot"

[[item]]
file = "crates/frame/fos-boot/src/boot.rs"
module = "crate::boot"
kind = "fn"
name = "handoff_entry"
class = "kernel_mechanism"
owner = "fos-boot"
status = "permitted"

[[item]]
file = "crates/frame/fos-boot/src/boot.rs"
module = "crate::boot"
kind = "fn"
name = "legacy_http_get"
class = "service_policy_or_protocol"
owner = "netd"
status = "open"
removal_bead = "fos-gmu0o.3.6"
"#;
        let base_inv = BootItemInventory::parse_toml(base_toml).expect("parse base");
        let base_src = r#"
pub fn handoff_entry() {}
pub fn legacy_http_get() {}
#[cfg(test)]
mod tests {
    fn unit_helper_ignored() {}
}
"#;
        let clean_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: base_src.to_owned(),
        }];
        let base_rep = check_fos_boot_items(&clean_unit, &base_inv, &live_triples);
        assert_eq!(base_rep.blocking_violations(), 0);
        assert_eq!(base_rep.permitted_mechanism_items, 1);
        assert_eq!(base_rep.open_misplaced_items, 1);
        assert!(!base_rep.tree_is_clean());
        assert!(!base_rep.findings.iter().any(|f| f.name == "handoff_entry"));

        // 2a. Policy function pasted under a new innocent name -> caught with suspected owner.
        let pasted_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!(
                "{base_src}\nfn totally_innocent_helper_v9() {{ let _ = http_get_l2(); }}\n"
            ),
        }];
        let pasted_rep = check_fos_boot_items(&pasted_unit, &base_inv, &live_triples);
        assert_eq!(pasted_rep.unclassified_items, 1);
        assert!(!pasted_rep.gate_usable());
        assert!(pasted_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name == "totally_innocent_helper_v9"
                && f.owner == "netd"
        }));

        // 2b. Policy function pasted through a macro (both literal body and metavar invocation).
        let macro_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!(
                "{base_src}\nmacro_rules! smuggle_ext4 {{ () => {{ fn pasted_ext4_reader() {{}} }}; }}\nmacro_rules! emit_srv {{ ($n:ident) => {{ fn $n() {{}} }}; }}\nemit_srv!(sneaky_tcp_router);\n"
            ),
        }];
        let macro_rep = check_fos_boot_items(&macro_unit, &base_inv, &live_triples);
        assert!(macro_rep.unclassified_items >= 3);
        assert!(macro_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name == "pasted_ext4_reader"
                && f.via_macro
                && f.owner == "ffsd"
        }));
        assert!(macro_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name == "emit_srv!sneaky_tcp_router"
                && f.via_macro
                && f.owner == "netd"
        }));

        // 2c. Policy function hidden behind a target #[cfg(...)] gate.
        let cfg_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!(
                "{base_src}\n#[cfg(all(target_arch = \"aarch64\", target_os = \"uefi\"))]\nfn hidden_arm_policy_gate() {{ let _ = ext4_mount(); }}\n"
            ),
        }];
        let cfg_rep = check_fos_boot_items(&cfg_unit, &base_inv, &live_triples);
        assert_eq!(cfg_rep.unclassified_items, 1);
        assert!(cfg_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name == "hidden_arm_policy_gate"
                && f.cfg_gate.as_deref().is_some_and(|c| c.contains("aarch64"))
                && f.owner == "ffsd"
        }));

        // 2d. Unclassified arbitrary new constant.
        let unclass_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!("{base_src}\nconst UNREVIEWED_BOOT_MAGIC: u64 = 42;\n"),
        }];
        let unclass_rep = check_fos_boot_items(&unclass_unit, &base_inv, &live_triples);
        assert_eq!(unclass_rep.unclassified_items, 1);
        assert!(unclass_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem && f.name == "UNREVIEWED_BOOT_MAGIC"
        }));

        // 2e. Removing a listed item without updating the table fails as StaleInventoryEntry.
        let stale_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: "pub fn handoff_entry() {}\n".to_owned(),
        }];
        let stale_rep = check_fos_boot_items(&stale_unit, &base_inv, &live_triples);
        assert_eq!(stale_rep.stale_entries, 1);
        assert!(!stale_rep.gate_usable());
        assert!(stale_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::StaleInventoryEntry && f.name == "legacy_http_get"
        }));

        // 2f. Marking a service_policy_or_protocol item `permitted` fails as InvalidInventoryEntry.
        let bad_toml = base_toml.replace("status = \"open\"", "status = \"permitted\"");
        let bad_inv = BootItemInventory::parse_toml(&bad_toml).expect("parse bad status");
        let bad_rep = check_fos_boot_items(&clean_unit, &bad_inv, &live_triples);
        assert!(bad_rep.invalid_entries >= 1);
        assert!(!bad_rep.gate_usable());

        // 2g. Anonymous `const _: () = { assert!(...); };` stays clean, while items smuggled
        //     inside an anonymous `const _: () = { ... };` block are caught fail-closed.
        let clean_anon_const = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!("{base_src}\nconst _: () = {{ assert!(1 + 1 == 2); }};\n"),
        }];
        let clean_anon_rep = check_fos_boot_items(&clean_anon_const, &base_inv, &live_triples);
        assert_eq!(
            clean_anon_rep.blocking_violations(),
            0,
            "assert-only anonymous const block must not trigger false positives: {:?}",
            clean_anon_rep.findings
        );

        let smuggled_anon_const = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!(
                "{base_src}\nconst _: () = {{ pub extern \"C\" fn smuggled_http_server() {{}} }};\n"
            ),
        }];
        let smuggled_anon_rep =
            check_fos_boot_items(&smuggled_anon_const, &base_inv, &live_triples);
        assert_eq!(smuggled_anon_rep.unclassified_items, 1);
        assert!(smuggled_anon_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name == "smuggled_http_server"
                && f.owner == "netd"
        }));

        // 2h. Deeply nested `cfg_if!` beyond MAX_ITEM_MACRO_DEPTH (= 8) MUST fail closed
        //     rather than silently dropping the nested subtree.
        let mut deep_boot_macro = "fn hidden_deep_ext4_server() {}\n".to_owned();
        for _ in 0..10 {
            deep_boot_macro = format!("cfg_if! {{ if #[cfg(all())] {{ {deep_boot_macro} }} }}");
        }
        let deep_boot_unit = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: format!("{base_src}\n{deep_boot_macro}\n"),
        }];
        let deep_boot_rep = check_fos_boot_items(&deep_boot_unit, &base_inv, &live_triples);
        assert!(
            deep_boot_rep.unclassified_items >= 1,
            "deeply nested cfg_if! in fos-boot must fail closed: {:?}",
            deep_boot_rep.findings
        );
        assert!(deep_boot_rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.via_macro
                && f.name.starts_with("cfg_if!depth_exceeded_")
                && f.owner == "ffsd"
        }));
    }

    #[test]
    fn fos_gmu0o_13_page_size_literal_lint_live_and_seeded_controls() {
        use crate::page_size_lint::{
            AuditedLayer, LiteralSpelling, PageSizeLintReason, check_page_size_literals,
        };
        use std::collections::BTreeMap;

        // 1. Live workspace crates above Frame MUST pass with 0 violations and accept
        //    existing non-page named constants (block sizes, buffer limits, bitflags).
        let root = repo_root();
        let mut live_files = BTreeMap::new();
        fn walk_rs(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
            for entry in fs::read_dir(dir).expect("read_dir") {
                let p = entry.expect("entry").path();
                if p.is_dir() {
                    if p.file_name().and_then(|s| s.to_str()) == Some("target") {
                        continue;
                    }
                    walk_rs(base, &p, out);
                } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    let rel = p
                        .strip_prefix(base)
                        .expect("strip")
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    out.insert(rel, fs::read_to_string(&p).expect("read rs"));
                }
            }
        }
        walk_rs(&root, &root.join("crates"), &mut live_files);
        let live_rep = check_page_size_literals(&live_files);
        assert!(
            live_rep.files_scanned > 0,
            "must scan live crates above Frame"
        );
        assert!(
            live_rep.crates_scanned >= 8,
            "expected Nucleus, Driver, and Service crates"
        );
        assert!(
            live_rep.named_non_page_consts_accepted >= 10,
            "expected harmless named block/limit/bitflag constants to be accepted"
        );
        assert!(
            live_rep.is_clean(),
            "live workspace above Frame has page-size literal violations: {:?}",
            live_rep.findings
        );

        // 2. Harmless named non-page constants MUST be accepted, along with Frame code,
        //    comments, string literals, MiB expressions (`4 * 1024 * 1024`), and `#[cfg(test)]`.
        let mut harmless = BTreeMap::new();
        harmless.insert(
            "crates/services/ffsd/src/device.rs".to_owned(),
            r#"
pub const BLOCK_SIZE: usize = 4096;
pub const MAX_WATCH_CAPACITY: usize = 4_096;
pub const BLK_F_MQ: u64 = 1 << 12;
pub const BIG_BUF: usize = 4 * 1024 * 1024;
// 4096 in a comment and "0x1000" in a string literal must never trigger.
pub fn msg() -> &'static str { "4096 0x1000 1 << 12 4 * 1024" }
#[cfg(test)]
mod tests {
    fn test_only() -> u64 { 4096 + 0x1000 + (1 << 12) + (4 * 1024) }
}
"#
            .to_owned(),
        );
        harmless.insert(
            "crates/frame/fos-frame-x86_64/src/paging.rs".to_owned(),
            "pub const PAGE_SIZE_4K: u64 = 4096;\nfn frame_ok(n: u64) -> u64 { n * 4096 }\n"
                .to_owned(),
        );
        let harmless_rep = check_page_size_literals(&harmless);
        assert!(
            harmless_rep.is_clean(),
            "harmless named non-page constants or Frame code were rejected: {:?}",
            harmless_rep.findings
        );
        assert_eq!(harmless_rep.files_scanned, 1);
        assert_eq!(harmless_rep.named_non_page_consts_accepted, 3);

        // 3. Seeded negative controls across ALL 4 layers (Nucleus, Graft, Driver, Service)
        //    and ALL 4 spellings (`4096`, `0x1000`, `1 << 12`, `4 * 1024`) plus page-size consts
        //    and block-evasion consts MUST all be refused!
        let mut seeded = BTreeMap::new();
        seeded.insert(
            "crates/nucleus/fos-nucleus-region/src/containment.rs".to_owned(),
            "pub fn charge(pages: u64) -> Option<u64> { pages.checked_mul(4096) }\n".to_owned(),
        );
        seeded.insert(
            "crates/graft/fos-graft-core/src/mm.rs".to_owned(),
            "pub fn next_va(va: u64) -> u64 { va + 0x1000 }\n".to_owned(),
        );
        seeded.insert(
            "crates/drivers/fos-drv-virtio/src/ring.rs".to_owned(),
            "pub fn ring_bytes(n: usize) -> usize { n * (1 << 12) }\n".to_owned(),
        );
        seeded.insert(
            "crates/services/ffsd/src/cache.rs".to_owned(),
            concat!(
                "pub const PAGE_SIZE: usize = 4096;\n",
                "pub fn slab_bytes(n: usize) -> usize { n * (4 * 1024) }\n",
                "const SNEAKY_LIMIT: usize = { let p = 4096; p };\n",
                "#[cfg(any(target_arch = \"x86_64\", test))]\n",
                "fn cfg_bypass(n: u64) -> u64 { n * 4096 }\n"
            )
            .to_owned(),
        );
        let seeded_rep = check_page_size_literals(&seeded);
        assert_eq!(seeded_rep.files_scanned, 4);
        assert_eq!(seeded_rep.crates_scanned, 4);
        assert_eq!(
            seeded_rep.findings.len(),
            7,
            "findings={:?}",
            seeded_rep.findings
        );
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Nucleus
                && f.spelling == LiteralSpelling::Decimal4096
                && f.reason == PageSizeLintReason::BarePageSizeLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Graft
                && f.spelling == LiteralSpelling::Hex0x1000
                && f.reason == PageSizeLintReason::BarePageSizeLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Driver
                && f.spelling == LiteralSpelling::Shift1Lt12
                && f.reason == PageSizeLintReason::BarePageSizeLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Service
                && f.spelling == LiteralSpelling::Mul4x1024
                && f.reason == PageSizeLintReason::BarePageSizeLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Service
                && f.const_name.as_deref() == Some("PAGE_SIZE")
                && f.reason == PageSizeLintReason::PageSizeConstLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Service
                && f.const_name.as_deref() == Some("SNEAKY_LIMIT")
                && f.reason == PageSizeLintReason::BarePageSizeLiteral
        }));
        assert!(seeded_rep.findings.iter().any(|f| {
            f.layer == AuditedLayer::Service
                && f.line == 5
                && f.spelling == LiteralSpelling::Decimal4096
        }));

        // 4. A test-only attribute hides what it marks and nothing behind it. The first six lines have a number in code
        //    that ships. In the others only the marked parts have one.
        let marked = concat!(
            "fn polls(#[cfg(test)] lines: &Lines, most: usize) -> [u8; 8] { read(most, 4096) }\n",
            "fn last(most: usize, #[cfg(test)] lines: &Lines) { read(most, 4096) }\n",
            "struct Held { #[cfg(test)] pub(crate) polls: u8 } fn held() -> usize { 4096 }\n",
            "fn closes() { let read = |most, #[cfg(test)] rounds| { most + 4096 }; }\n",
            "fn passes() { read(#[cfg(test)] rounds, 4096); }\n",
            "fn picks(x: Op) -> u8 { match x { #[cfg(test)] Op::A => 1, Op::B => size(4096) } }\n",
            "struct Kept { #[cfg(test)] pub seen: [u8; 4096], #[cfg(test)] last: [u8; 4096] }\n",
            "fn takes(#[cfg(test)] early: [u8; 4096], #[cfg(test)] late: [u8; 4096]) {\n",
            "    #[cfg(test)] note(early, 4096);\n",
            "    #[cfg(test)] if late.len() == 4096 { note(late, 4096); }\n",
            "    #[cfg(test)] { note(late, 4096) }\n",
            "    #[cfg(test)] let sum: Pair<A, B> = pair(4096);\n",
            "}\n",
            "#[cfg(test)] pub(crate) fn helps<A, B>(a: A, b: B) -> usize { 4096 }\n"
        );
        let name = "crates/services/hosted-plane/src/bus/mcp.rs".to_owned();
        let marked_rep = check_page_size_literals(&BTreeMap::from([(name, marked.to_owned())]));
        let lines: Vec<usize> = marked_rep.findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, [1, 2, 3, 4, 5, 6], "{:?}", marked_rep.findings);

        // 5. Only a declaration names its number, and only its own. The first four lines are refused: a generic
        //    parameter, alone, behind another and with a default, and a page's number in the type.
        let named = concat!(
            "fn copies<const N: usize>(from: &[u8; N]) { read(from, 4096) } const LATER: usize = 1;\n",
            "impl<A, const N: usize> Held<A, N> { fn most() -> usize { 4096 } } type Later = u8;\n",
            "struct Room<const N: usize = 4096>([u8; N]);\n",
            "const PAGE_OF_ZEROS: [u8; 4096] = ZEROS;\n",
            "pub(crate) const SECTOR: [u8; 4096] = ZEROS;\n",
            "#[allow(dead_code)] const MOST: usize = 4096;\n",
            "impl Held { const MOST: usize = 4096; pub const LEAST: usize = 0x1000; }\n"
        );
        let name = "crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_calls.rs".to_owned();
        let named_rep = check_page_size_literals(&BTreeMap::from([(name, named.to_owned())]));
        let lines: Vec<usize> = named_rep.findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, [1, 2, 3, 4], "{:?}", named_rep.findings);
        assert_eq!(named_rep.named_non_page_consts_accepted, 4);
    }
}
