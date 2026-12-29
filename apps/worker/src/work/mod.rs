//! Parse work received from the node and check returned solutions.

mod hashing;
mod progress;
pub use progress::Progress;

use crate::Miner;
use anyhow::{ensure, Context, Result};
use base::types::BlockHeader;
use field::{Address, DiamondNumber, Encode, Fixed8, Hash};
use mainnet::diamond::{self, verify_diamond_reward, DiamondRound};
use protocol::mainnet::hacd::custom_message_present;
use serde_json::Value;
use sys::ToHex;

pub(crate) enum Work {
    Block {
        header: BlockHeader,
        target: Hash,
        coin: Hash,
    },
    Diamond {
        round: DiamondRound,
        reward: Address,
        message: Hash,
        start: u64,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum Solution {
    Block {
        height: u64,
        coin: [u8; 32],
        nonce: u32,
        hash: [u8; 32],
    },
    Diamond(Vec<u8>),
}

fn bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    let s = v.as_str().context("expected hex bytes")?;
    Ok(sys::fixed_from_hex(s.as_bytes())?)
}

impl Work {
    pub fn parse(miner: Miner, v: &Value) -> Result<Self> {
        Ok(match miner {
            Miner::Block => {
                let header = BlockHeader::decode_intro(&bytes::<{ BlockHeader::INTRO_SIZE }>(
                    &v["block_intro"],
                )?)?;
                ensure!(
                    Some(header.height) == v["height"].as_u64(),
                    "inconsistent block height"
                );
                Self::Block {
                    header,
                    target: Hash::from(bytes::<32>(&v["target_hash"])?),
                    coin: Hash::from(bytes::<32>(&v["coinbase_nonce"])?),
                }
            }
            Miner::Diamond => {
                let number = DiamondNumber::from_checked(
                    v["number"].as_u64().context("missing number")?.try_into()?,
                )
                .filter(|n| n.uint() > 0)
                .context("invalid diamond number")?;
                let prev_hash = Hash::from(bytes::<32>(&v["prev_hash"])?);
                let reward = Address::from_readable(
                    v["reward_address"]
                        .as_str()
                        .context("missing reward address")?,
                    mainnet::params::address_policy().context(),
                )?;
                verify_diamond_reward(reward)?;
                let custom = custom_message_present(number);
                ensure!(
                    Some(custom) == v["custom_message_required"].as_bool(),
                    "diamond rules mismatch"
                );
                let mut random = [0; 40];
                getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
                let start = u64::from_be_bytes(random[..8].try_into().unwrap());
                let message = if custom {
                    Hash::from(<[u8; 32]>::try_from(&random[8..]).unwrap())
                } else {
                    Hash::default()
                };
                Self::Diamond {
                    round: DiamondRound { number, prev_hash },
                    reward,
                    message,
                    start,
                }
            }
        })
    }

    pub fn notice(&self, wait: u64) -> String {
        match self {
            Self::Block { header, coin, .. } => format!(
                "/miner/notice?height={}&coinbase_nonce={}&wait={wait}",
                header.height,
                coin.as_ref().to_hex()
            ),
            Self::Diamond { round, reward, .. } => format!(
                "/diamondminer/notice?number={}&prev_hash={}&reward_address={}&wait={wait}",
                round.number.uint(),
                round.prev_hash.as_ref().to_hex(),
                reward.to_readable()
            ),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Block { header, .. } => format!("block {}", header.height),
            Self::Diamond { round, reward, .. } => format!(
                "diamond {} reward {}",
                round.number.uint(),
                reward.to_readable()
            ),
        }
    }

    pub fn check(&self, offset: u64) -> Option<Solution> {
        match self {
            Self::Block {
                header,
                coin,
                target,
            } => {
                let nonce = offset as u32;
                let mut h = *header;
                h.nonce = nonce;
                let hash = mainnet::block_hash(h.height, &h.encode_intro());
                if hash.as_ref() > target.as_ref() {
                    return None;
                }
                Some(Solution::Block {
                    height: h.height,
                    coin: *coin.as_array(),
                    nonce,
                    hash: *hash.as_array(),
                })
            }
            Self::Diamond {
                round,
                reward,
                message,
                start,
            } => {
                let nonce = Fixed8::from(start.wrapping_add(offset).to_be_bytes());
                let action = round.search(*reward, nonce, *message)?;
                Some(Solution::Diamond(action.encode()))
            }
        }
    }
}
