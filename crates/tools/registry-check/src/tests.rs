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
