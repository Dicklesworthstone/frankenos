//! Deterministic `LAB.09` G0 loader & handle fuzzer, minimizer, and corpus replay crate.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod boot_info;
pub mod frm04;
pub mod frm05;
pub mod g1_abi;
pub mod handle_ops;
pub mod minimize;
pub mod nuc03;
pub mod nuc03_smp;
pub mod nuc05;
pub mod nuc10;
pub mod programs;
pub mod sec03;
pub mod sha256;
pub mod threads;
