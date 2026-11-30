//! Node / worker version banner constants (aligned with fullnodedev `app::version`).

pub const HACASH_NODE_VERSION: &str = "1.4.0";
pub const HACASH_NODE_BUILD_TIME: &str = "2026/11/19#1";

/// Persistent chain-state format version (`state_v{N}`). Bump this whenever a
/// state layout or rebuild result changes.
pub const DB_VERSION: u32 = 1;
