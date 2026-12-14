//! Deterministic `LAB.03` G0 virtual clock, interrupt, entropy tape, and fault-plan crate.
#![forbid(unsafe_code)]

pub mod clock;
pub mod faults;
pub mod sha256;
