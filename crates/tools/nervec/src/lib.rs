//! Nerve interface compiler, DEC-87 evolution checker, independent FOS-INV-57
//! binding validator, and hosted `fos.lease@1` transport runner (`AGT.01` G0).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod ast;
pub mod check;
pub mod codegen;
pub mod contract_kit;
pub mod fos_cli;
pub mod hosted;
pub mod json;
pub mod parser;
pub mod plane_session;
pub mod secret_input;
pub mod sha256;
pub mod validator;
