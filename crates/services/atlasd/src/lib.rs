//! Atlas: the SQL view of Witness (plan §20), on FrankenSQLite.
//!
//! [`hosted`] turns the log of the hosted plane into statements, a [`store::Store`] applies them to
//! one copy, and [`query`] lets a client ask it one `SELECT`. [`replicas::Replicas`] answers from
//! several copies. [`project`](mod@project) and [`qualify`] belong to the qualification of the
//! engine.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod hosted;
pub mod project;
pub mod qualify;
pub mod query;
pub mod replicas;
pub mod simdisk;
pub mod store;
pub mod verify;
