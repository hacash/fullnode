pub use mainnet_headers::{block_hash, block_hash_repeat};

pub struct X16rs;

#[cfg(feature = "execute")]
impl engine::BlockHasher for X16rs {
    const HASH: fn(u64, &[u8]) -> field::Hash = block_hash;
}
