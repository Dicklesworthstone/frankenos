//! Deterministic `LAB.03` G0+G1 virtual clock, interrupt, entropy tape, storage/network
//! fault-plan, and replay crate.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod clock;
pub mod devices_g1;
pub mod faults;
pub mod sha256;
