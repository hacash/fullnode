//! Construct mining inputs and mint actions for the next diamond number.

use super::{
    check_diamond_difficulty, check_diamond_hash_result, mine_diamond, mine_diamond_hash_repeat,
    verify_diamond_hash, verify_diamond_reward,
};
use field::{Address, DiamondName, DiamondNumber, Fixed8, Hash};
use protocol::mainnet::hacd::{custom_message_present, HacdMint};
use sys::{errc, Ret};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiamondRound {
    pub number: DiamondNumber,
    pub prev_hash: Hash,
}

impl DiamondRound {
    pub fn hashes(&self, reward: Address, nonce: Fixed8, message: Hash) -> ([u8; 32], [u8; 32]) {
        let (stuff, len) = self.input(reward, nonce, message);
        let seed = sys::calculate_hash(&stuff[..len]);
        (
            seed,
            x16rs::x16rs_hash(mine_diamond_hash_repeat(self.number.uint()), &seed),
        )
    }

    /// X16RS seed before SHA3. The message is absent before its activation.
    pub fn input(&self, reward: Address, nonce: Fixed8, message: Hash) -> ([u8; 93], usize) {
        let mut bytes = [0; 93];
        bytes[..32].copy_from_slice(self.prev_hash.as_ref());
        bytes[32..40].copy_from_slice(nonce.as_array());
        bytes[40..61].copy_from_slice(reward.as_array());
        if custom_message_present(self.number) {
            bytes[61..].copy_from_slice(message.as_ref());
            (bytes, 93)
        } else {
            (bytes, 61)
        }
    }

    pub fn mint(&self, reward: Address, nonce: Fixed8, custom_message: Hash) -> Ret<HacdMint> {
        verify_diamond_reward(reward)?;
        if self.number.uint() == 0 {
            return Err(errc(
                "mainnet_diamond_number",
                "diamond number must be positive",
            ));
        }
        let (first_hash, medium_hash, diamond_string) = mine_diamond(
            self.number,
            &self.prev_hash,
            &nonce,
            &reward,
            &custom_message,
        );
        let name = verify_diamond_hash(
            self.number.uint(),
            &first_hash,
            &medium_hash,
            &diamond_string,
        )?;
        Ok(self.action(reward, nonce, custom_message, name))
    }

    fn action(&self, reward: Address, nonce: Fixed8, message: Hash, name: DiamondName) -> HacdMint {
        let mut mint = HacdMint::with(name, self.number);
        mint.d.prev_hash = self.prev_hash;
        mint.d.nonce = nonce;
        mint.d.address = reward;
        mint.d.custom_message = if custom_message_present(self.number) {
            message
        } else {
            Hash::default()
        };
        mint
    }

    /// Searching a nonce normally misses. Only construct the action for a valid proof.
    pub fn search(&self, reward: Address, nonce: Fixed8, message: Hash) -> Option<HacdMint> {
        let (first, medium, digits) =
            mine_diamond(self.number, &self.prev_hash, &nonce, &reward, &message);
        let name = check_diamond_hash_result(&digits)?;
        if !check_diamond_difficulty(self.number.uint(), &first, &medium) {
            return None;
        }
        Some(self.action(reward, nonce, message, DiamondName::from(name)))
    }
}
