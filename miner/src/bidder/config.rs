//! Validate fee bounds and round them to the compact fee representation.

use super::production;
use field::{Address, Amount, AmtCpr};
use sys::{errc, Ret};

#[derive(Clone, Debug)]
pub struct BidConfig {
    pub(super) reward: Address,
    bid_rewards: Vec<Address>,
    pub(super) minimum: Amount,
    pub(super) maximum: Amount,
    pub(super) step: Amount,
}

impl BidConfig {
    pub fn new(
        reward: Address,
        minimum: Option<Amount>,
        maximum: Option<Amount>,
        step: Option<Amount>,
    ) -> Ret<Self> {
        production::verify_diamond_reward(reward)?;
        let minimum = minimum.unwrap_or_else(|| Amount::mei(1));
        let maximum = maximum.unwrap_or_else(|| Amount::mei(31));
        let step = step.unwrap_or_else(|| Amount::coin(5, 247));
        if !minimum.is_positive() || !step.is_positive() || maximum < minimum {
            return Err(errc(
                "miner_bid_config",
                "invalid diamond bid fee limits or step",
            ));
        }
        let minimum = minimum.compress(2, AmtCpr::Grow)?;
        let maximum = maximum.compress(2, AmtCpr::Discard)?;
        let step = step.compress(2, AmtCpr::Grow)?;
        if maximum < minimum {
            return Err(errc(
                "miner_bid_config",
                "no compact diamond bid fee fits the configured limits",
            ));
        }
        Ok(Self {
            reward,
            bid_rewards: vec![reward],
            minimum,
            maximum,
            step,
        })
    }

    pub fn with_bid_rewards(mut self, rewards: Vec<Address>) -> Ret<Self> {
        if !rewards.contains(&self.reward) {
            return Err(errc("miner_bid_config", "bid_rewards must include reward"));
        }
        for (index, &address) in rewards.iter().enumerate() {
            production::verify_diamond_reward(address)?;
            if rewards[..index].contains(&address) {
                return Err(errc("miner_bid_config", "duplicate address in bid_rewards"));
            }
        }
        self.bid_rewards = rewards;
        Ok(self)
    }

    pub fn bid_rewards(&self) -> &[Address] {
        &self.bid_rewards
    }

    pub fn reward(&self) -> Address {
        self.reward
    }

    pub fn minimum(&self) -> &Amount {
        &self.minimum
    }

    pub fn maximum(&self) -> &Amount {
        &self.maximum
    }

    pub fn step(&self) -> &Amount {
        &self.step
    }
}
