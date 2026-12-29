//! Block and coinbase validity, proof of work, target adjustment and the genesis state.

pub(crate) mod coinbase;
pub mod diamond;
mod pow;
pub use coinbase::CoinbaseTx;
pub use pow::{block_hash, block_hash_repeat, X16rs};

#[cfg(feature = "chain")]
mod block;
#[cfg(feature = "headers")]
pub use mainnet_headers::headers;
#[cfg(feature = "chain")]
pub(crate) mod difficulty;
#[cfg(feature = "execute")]
pub(crate) mod genesis;
#[cfg(feature = "chain")]
pub use block::MainnetRules;
#[cfg(feature = "headers")]
pub use mainnet_headers::difficulty_target;
