//! Build mining inputs, hash nonces and produce candidate solutions.

use super::{diamond, Progress, Work};
use field::Fixed8;

impl Work {
    #[cfg(feature = "opencl")]
    pub fn input(&self, first: u64) -> (Vec<u8>, u64, u32, worker_opencl::Filter) {
        match self {
            Self::Block { header, target, .. } => (
                header.encode_intro().to_vec(),
                first,
                mainnet::block_hash_repeat(header.height) as u32,
                worker_opencl::Filter::Block(*target.as_array()),
            ),
            Self::Diamond {
                round,
                reward,
                message,
                start,
            } => {
                let (data, len) = round.input(*reward, Fixed8::default(), *message);
                (
                    data[..len].to_vec(),
                    start.wrapping_add(first),
                    diamond::mine_diamond_hash_repeat(round.number.uint()) as u32,
                    worker_opencl::Filter::Diamond(round.number.uint()),
                )
            }
        }
    }
    pub fn hash(&self, offset: u64) -> [u8; 32] {
        match self {
            Self::Block { header, .. } => {
                let mut h = *header;
                h.nonce = offset as u32;
                *mainnet::block_hash(h.height, &h.encode_intro()).as_array()
            }
            Self::Diamond {
                round,
                reward,
                message,
                start,
            } => {
                let nonce = Fixed8::from(start.wrapping_add(offset).to_be_bytes());
                round.hashes(*reward, nonce, *message).1
            }
        }
    }
    pub fn candidate(&self, digest: [u8; 32], stats: &mut Progress) -> bool {
        stats.count += 1;
        match self {
            Self::Block { target, .. } => {
                stats.block(digest);
                digest.as_slice() <= target.as_ref()
            }
            Self::Diamond { .. } => {
                let digits = diamond::diamond_hash(&digest);
                stats.diamond(digits);
                diamond::check_diamond_hash_result(&digits).is_some()
            }
        }
    }
}
