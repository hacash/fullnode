//! In-process test support for the Hacash fullnode workspace.
//!
//! The simulation implementation moved to the dependency-free `simcore` crate
//! (so `fitshc` no longer links the node composition root through `app`);
//! this crate is a pure re-export shim that keeps every historical
//! `testkit::sim::...` path resolving for downstream path-dependency
//! consumers (e.g. the fullnodetest carrier crates). It contains no
//! implementation code and no global protocol setup.

pub use simcore::sim;
