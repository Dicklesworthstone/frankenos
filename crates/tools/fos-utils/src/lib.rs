//! `RUN.02 G3` (`fos-81ogv`: `fos-bzo5`, `fos-rlps`, `fos-rviv`, `fos-3l7v`, `fos-lhhz`):
//! Native multi-call core utilities (`fos-utils`) and capability-gated `fos-ssh-client`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod envelope;
pub mod sha256;
pub mod ssh;
pub mod utils;
