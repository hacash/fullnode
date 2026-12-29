//! Parse mining and bidding options. Keep secret material out of the printed configuration.

use crate::{BidSettings, MiningConfig};
use field::{Address, Amount, Fixed16};
use std::num::NonZeroU64;
use sys::{ini::Ini, Ret};

impl MiningConfig {
    pub(super) fn parse(ini: &mut Ini<'_>) -> Ret<(Self, String)> {
        let mut section = ini.take("miner");
        let enable = section.flag("enable", false)?;
        let reward = section.take("reward");
        let message = section.take("message").unwrap_or_default();
        let refresh = section.take("refresh_after_secs");
        let block = if enable {
            let address = reward.ok_or_else(|| section.invalid("reward"))?;
            let reward =
                Address::from_readable(address, mainnet::params::address_policy().context())
                    .map_err(|_| section.invalid("reward"))?;
            let mut bytes = [b' '; 16];
            let len = bytes.len().min(message.len());
            bytes[..len].copy_from_slice(&message.as_bytes()[..len]);
            let refresh = refresh
                .map(str::parse::<u64>)
                .transpose()
                .map_err(|_| section.invalid("refresh_after_secs"))?
                .unwrap_or(0);
            let mut config = miner::BlockMinerConfig::new(reward, Fixed16::from(bytes))?;
            config.refresh_after = NonZeroU64::new(refresh);
            Some(config)
        } else {
            None
        };
        section.finish()?;

        let mut section = ini.take("diamond_miner");
        let diamond = section.flag("enable", false)?;
        let auto_bid = section.flag("auto_bid", diamond)?;
        let reward = section.take("reward");
        let rewards = section.take("bid_rewards");
        let password = section.take("bid_password");
        let minimum = section.take("bid_min");
        let maximum = section.take("bid_max");
        let step = section.take("bid_step");
        let bid = if diamond || auto_bid {
            let address = reward.ok_or_else(|| section.invalid("reward"))?;
            let reward =
                Address::from_readable(address, mainnet::params::address_policy().context())
                    .map_err(|_| section.invalid("reward"))?;
            let password = password
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| section.invalid("bid_password"))?;
            let amount = |key, value: Option<&str>| {
                value
                    .map(Amount::from)
                    .transpose()
                    .map_err(|_| section.invalid(key))
            };
            let minimum = amount("bid_min", minimum)?;
            let maximum = amount("bid_max", maximum)?;
            let step = amount("bid_step", step)?;
            let account =
                sys::Account::create_by(password).map_err(|_| section.invalid("bid_password"))?;
            let config = miner::BidConfig::new(reward, minimum, maximum, step)?;
            let config = if let Some(list) = rewards {
                let addresses = list
                    .split(',')
                    .map(|value| {
                        Address::from_readable(
                            value.trim(),
                            mainnet::params::address_policy().context(),
                        )
                        .map_err(|_| section.invalid("bid_rewards"))
                    })
                    .collect::<Ret<Vec<_>>>()?;
                config
                    .with_bid_rewards(addresses)
                    .map_err(|_| section.invalid("bid_rewards"))?
            } else {
                config
            };
            Some(BidSettings {
                config,
                account,
                diamond,
                auto_bid,
            })
        } else {
            None
        };
        section.finish()?;
        Ok((Self { block, bid }, message.to_owned()))
    }

    pub(super) fn print(&self, message: &str) {
        println!("\n[miner]\nenable = {}", self.block.is_some());
        if let Some(block) = &self.block {
            println!(
                "reward = {}\nmessage = {}\nrefresh_after_secs = {}",
                block.reward().to_readable(),
                message,
                block.refresh_after.map_or(0, NonZeroU64::get),
            );
        }
        println!(
            "\n[diamond_miner]\nenable = {}\nauto_bid = {}",
            self.bid.as_ref().is_some_and(|bid| bid.diamond),
            self.bid.as_ref().is_some_and(|bid| bid.auto_bid),
        );
        if let Some(bid) = &self.bid {
            let rewards = bid
                .config
                .bid_rewards()
                .iter()
                .map(|address| address.to_readable())
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "reward = {}\nbid_rewards = {}\n# bid_password omitted\nbid_min = {}\nbid_max = {}\nbid_step = {}",
                bid.config.reward().to_readable(),
                rewards,
                bid.config.minimum().to_fin_string(),
                bid.config.maximum().to_fin_string(),
                bid.config.step().to_fin_string(),
            );
        }
    }
}
