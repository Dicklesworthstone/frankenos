//! GOV.02 checks on normalized rows, before any gate can use them as evidence.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod boot_inventory;
pub mod json;
pub mod page_size_lint;
pub mod placement;
pub mod registries;
pub mod scripts_gate;
pub mod toml;

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Target<'a> {
    pub package: &'a str,
    pub kind: &'a str,
    pub name: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invariant<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub checker: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Subject<'a> {
    pub model: &'a str,
    pub task: &'a str,
    pub gate: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Edge<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub kind: &'a str,
}

/// Frozen by the caller, independently of the rows being checked.
pub struct Requirements<'a> {
    pub targets: &'a [Target<'a>],
    pub invariants: &'a [Invariant<'a>],
    pub subjects: &'a [(Subject<'a>, &'a str)],
    pub allowed_edges: &'a [Edge<'a>],
}

pub struct Observations<'a> {
    /// Each target and whether it forbids unsafe code.
    pub targets: &'a [(Target<'a>, bool)],
    pub invariants: &'a [Invariant<'a>],
    pub subjects: &'a [(Subject<'a>, Option<&'a str>)],
    pub edges: &'a [Edge<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Group {
    Targets,
    Invariants,
    Subjects,
    Edges,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidRequirements,
    Missing,
    Duplicate,
    Unexpected,
    UnsafeAllowed,
    WrongOwner,
    UnknownChecker,
    WrongChecker,
    MissingOwner,
    ForbiddenEdge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Finding {
    pub group: Group,
    /// One-based. Missing and InvalidRequirements refer to the frozen input.
    pub row: usize,
    pub reason: Reason,
}

fn inventory<K: Ord>(
    group: Group,
    required: impl Iterator<Item = K>,
    observed: impl Iterator<Item = K>,
    check: impl Fn(usize, usize) -> Result<(), Reason>,
) -> Result<(), Finding> {
    let mut remaining = BTreeMap::new();
    let fault = |index, reason| Finding {
        group,
        row: index + 1,
        reason,
    };
    for (index, key) in required.enumerate() {
        if remaining.insert(key, Some(index)).is_some() {
            return Err(fault(index, Reason::InvalidRequirements));
        }
    }
    if remaining.is_empty() {
        return Err(fault(0, Reason::InvalidRequirements));
    }
    for (index, key) in observed.enumerate() {
        let entry = remaining
            .get_mut(&key)
            .ok_or_else(|| fault(index, Reason::Unexpected))?;
        let expected = entry
            .take()
            .ok_or_else(|| fault(index, Reason::Duplicate))?;
        check(index, expected).map_err(|reason| fault(index, reason))?;
    }
    if let Some(&index) = remaining.values().flatten().min() {
        return Err(fault(index, Reason::Missing));
    }
    Ok(())
}

fn check_binding(
    row: Invariant<'_>,
    binding: Invariant<'_>,
    checkers: &BTreeSet<&str>,
) -> Result<(), Reason> {
    if row.owner != binding.owner {
        return Err(Reason::WrongOwner);
    }
    if !checkers.contains(row.checker) {
        return Err(Reason::UnknownChecker);
    }
    if row.checker != binding.checker {
        return Err(Reason::WrongChecker);
    }
    Ok(())
}

/// Check the safe G0 scaffold. No boundary exception is available in this profile.
pub fn check_scaffold(required: &Requirements<'_>, rows: &Observations<'_>) -> Result<(), Finding> {
    let checkers: BTreeSet<_> = required.invariants.iter().map(|r| r.checker).collect();
    inventory(
        Group::Targets,
        required.targets.iter().copied(),
        rows.targets.iter().map(|r| r.0),
        |i, _| rows.targets[i].1.then_some(()).ok_or(Reason::UnsafeAllowed),
    )?;
    inventory(
        Group::Invariants,
        required.invariants.iter().map(|r| r.id),
        rows.invariants.iter().map(|r| r.id),
        |i, expected| check_binding(rows.invariants[i], required.invariants[expected], &checkers),
    )?;
    inventory(
        Group::Subjects,
        required.subjects.iter().map(|r| r.0),
        rows.subjects.iter().map(|r| r.0),
        |i, expected| match rows.subjects[i].1 {
            None => Err(Reason::MissingOwner),
            Some(owner) if owner.trim().is_empty() => Err(Reason::MissingOwner),
            Some(owner) if owner != required.subjects[expected].1 => Err(Reason::WrongOwner),
            Some(_) => Ok(()),
        },
    )?;
    let mut seen = BTreeSet::new();
    for (index, edge) in rows.edges.iter().enumerate() {
        let reason = if !seen.insert(edge) {
            Reason::Duplicate
        } else if edge.from == "fos-reference" || !required.allowed_edges.contains(edge) {
            Reason::ForbiddenEdge
        } else {
            continue;
        };
        return Err(Finding {
            group: Group::Edges,
            row: index + 1,
            reason,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
