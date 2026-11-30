//! In-memory simulation core for the Hacash execution stack: memory chains,
//! the gas-metered [`sim::simchain::SimChain`], differential harnesses and the
//! JSON/state helpers behind the fitsh contract test runner.
//!
//! Deliberately free of `app`/`db`/`node`/`server`/`api` dependencies: the
//! fitsh compiler CLI (`fitshc`) links this crate directly, so its release
//! artifact stays independent of the node composition root (release.sh keeps
//! `fitshc` in its own package). The standard registry assembly is re-exported
//! from `mint::registry`; `app` re-exports the same items, so production
//! callers keep their `app::Registry` paths.
//!
//! The `sim` modules were moved verbatim from the former `testkit::sim` (the
//! `testkit` crate keeps a pure re-export shim for its path-dependency
//! consumers). The `extern crate self as app` alias below keeps their original
//! `app::Registry` / `app::standard_registry*` paths compiling byte-for-byte
//! while resolving to the in-tree registry — without a dependency on the
//! `app` crate.

extern crate self as app;

pub use mint::registry::{Registry, standard_registry, standard_registry_with_params};

pub mod sim;
