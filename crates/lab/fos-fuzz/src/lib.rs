//! Deterministic `LAB.09` G0 loader & handle fuzzer, minimizer, and corpus replay crate.
#![forbid(unsafe_code)]

pub mod boot_info;
pub mod frm04;
pub mod g1_abi;
pub mod handle_ops;
pub mod minimize;
pub mod nuc03_smp;
pub mod nuc10;
pub mod sha256;
