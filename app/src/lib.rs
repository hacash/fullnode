//! Process-level Hacash applications. [`fullnode`] owns the standard node
//! process; [`worker`] contains the independent mining clients.

mod apps;
pub mod fullnode;
mod launch;
pub mod version;
pub mod worker;

pub use fullnode::{Fullnode, run, run_with_scaner};
// The component registry and the standard Hacash assembly live in `mint`
// (the lowest crate depending on every wire/exec provider); re-exported here
// so the application-facing API stays `app::Registry` / `app::standard_registry*`.
pub use mint::registry::{Registry, standard_registry, standard_registry_with_params};
pub use version::{DB_VERSION, HACASH_NODE_BUILD_TIME, HACASH_NODE_VERSION};
