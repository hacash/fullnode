use base::types::{MempoolPolicy, TxProtocol, TxSign};
use field::{Address, Amount, Bool, Decode, Encode, Fixed16, Hash, Reader, Uint1};
use protocol::prelude::PreludeNoAction;
use sys::{codes, errc, Rerr, Ret};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoinbaseTx {
    pub address: Address,
    pub reward: Amount,
    pub message: Fixed16,
    pub exist: Bool,
    pub miner_nonce: Hash,
    pub witness_count: Uint1,
}

impl CoinbaseTx {
    pub const TYPE: u8 = 0;
}

impl Encode for CoinbaseTx {
    fn size(&self) -> usize {
        Uint1::SIZE
            + self.address.size()
            + self.reward.size()
            + self.message.size()
            + self.exist.size()
            + if self.exist.is_true() {
                self.miner_nonce.size() + self.witness_count.size()
            } else {
                0
            }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint1::from(Self::TYPE).encode_to(out);
        self.address.encode_to(out);
        self.reward.encode_to(out);
        self.message.encode_to(out);
        self.exist.encode_to(out);
        if self.exist.is_true() {
            self.miner_nonce.encode_to(out);
            self.witness_count.encode_to(out);
        }
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for CoinbaseTx {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.address.validate(ctx)
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut reader = Reader::new(buf, ctx);
        let ty: Uint1 = reader.read()?;
        if ty.uint() != Self::TYPE {
            return Err(errc(codes::INVALID_FORMAT, "coinbase type must be zero"));
        }
        let address = reader.read()?;
        let reward = reader.read()?;
        let message = reader.read()?;
        let exist: Bool = reader.read()?;
        let (miner_nonce, witness_count) = if exist.is_true() {
            (reader.read()?, reader.read()?)
        } else {
            (Hash::default(), Uint1::from(0))
        };
        Ok((
            Self {
                address,
                reward,
                message,
                exist,
                miner_nonce,
                witness_count,
            },
            reader.used(),
        ))
    }
}

impl TxProtocol for CoinbaseTx {
    type Action = PreludeNoAction;

    fn ty(&self) -> u8 {
        Self::TYPE
    }

    fn main(&self) -> Address {
        self.address
    }

    fn fee(&self) -> &Amount {
        Amount::zero_ref()
    }

    fn author(&self) -> Option<Address> {
        Some(self.address)
    }

    fn block_reward(&self) -> Option<&Amount> {
        Some(&self.reward)
    }

    fn block_message(&self) -> Option<&Fixed16> {
        Some(&self.message)
    }

    fn mempool_policy(&self) -> MempoolPolicy {
        MempoolPolicy::Forbidden
    }

    fn is_block_prelude(&self) -> bool {
        true
    }
}

impl TxSign for CoinbaseTx {
    fn id(&self) -> Hash {
        Hash::from(sys::calculate_hash(self.encode()))
    }

    fn req_sign(&self, _policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        Ok(Vec::new())
    }

    fn verify_signature(&self, _policy: &chain_policy::ChainPolicy) -> Rerr {
        Ok(())
    }
}

#[cfg(feature = "execute")]
impl base::types::TxExec for CoinbaseTx {
    fn execute(&self, ledger: &mut dyn base::Ledger) -> Rerr {
        base::corestate::hac_add(ledger.layer(), &self.address, &self.reward)?;
        let features = ledger.receipt_features();
        if features.any(protocol::receipt::REWARD) {
            ledger.record_event(
                protocol::receipt::EventData::Reward {
                    receiver: self.address,
                    amount: self.reward.clone(),
                }
                .into(),
            );
        }
        if features.any(protocol::receipt::BURN) && self.address == base::BLACKHOLE_ADDR {
            ledger.record_event(
                protocol::receipt::EventData::Burn {
                    owner: self.address,
                    asset: base::TransferAsset::Hac(self.reward.clone()),
                    kind: protocol::receipt::BURN_REWARD_KIND,
                }
                .into(),
            );
        }
        Ok(())
    }
}

/// Old `verify_coinbase`: the prelude reward must equal the scheduled block
/// reward at `height` (`Amount::mei(block_reward_number(height))`).
#[cfg(feature = "chain")]
pub fn verify_coinbase(height: u64, reward: &Amount) -> Rerr {
    let need = Amount::mei(crate::params::block_reward_number(height)?);
    if &need != reward {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "block coinbase reward expected {} but got {}",
                need.to_fin_string(),
                reward.to_fin_string()
            ),
        ));
    }
    Ok(())
}

/// Old `verify_coinbase_privakey`: the coinbase author (when present) must
/// be a PRIVAKEY-version address and not a system address with an unknown
/// private key.
#[cfg(feature = "chain")]
pub fn verify_coinbase_privakey(author: Option<Address>) -> Rerr {
    let Some(addr) = author else {
        return Ok(());
    };
    if !crate::params::address_policy().is_signer(&addr) {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "coinbase address {} must be PRIVAKEY type but got version {}",
                addr.to_readable(),
                addr.version()
            ),
        ));
    }
    if crate::params::address_policy().is_unknown(&addr) {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "coinbase address {} is a system address with unknown private key",
                addr.to_readable()
            ),
        ));
    }
    Ok(())
}
