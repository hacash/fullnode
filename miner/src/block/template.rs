//! Pack transactions against a captured parent and update the coinbase and Merkle root
//! for each nonce.

use base::types::{
    calculate_mrkl_prelude_modify, calculate_mrkl_prelude_update, BlockHeader, TxSign,
};
use base::types::{Block, Transaction, TxRef};
use chain::{ChainCodec, HeadPosition, NetworkBlock};
use field::{Address, Encode, Fixed16, Hash};
use mainnet::{production, CoinbaseTx, HacashChain, HacashEngine, HacashNode, Mainnet};
use node::transactions::PackOptions;
use std::sync::Arc;
use sys::{errc, Ret};

pub struct BlockTemplate<E: HacashEngine = Mainnet> {
    parent: HeadPosition,
    pub(super) header: BlockHeader,
    target: Hash,
    coinbase: CoinbaseTx,
    pub(super) transactions: Arc<[base::TxRefOf<E>]>,
    pub(super) merkle_branch: Arc<[Hash]>,
    codec: ChainCodec<HacashChain<E>>,
}

impl<E: HacashEngine> BlockTemplate<E> {
    /// Returns no template while the writer is busy or applying a P2P batch,
    /// the production limit has been reached, or the canonical head changes during preparation.
    pub fn build(
        node: &HacashNode<E>,
        reward: Address,
        message: Fixed16,
        now: u64,
    ) -> Ret<Option<Self>> {
        match Self::try_build(node, reward, message, now) {
            Err(error) if chain::codes::is_read_race(&error) => Ok(None),
            result => result,
        }
    }

    fn try_build(
        node: &HacashNode<E>,
        reward: Address,
        message: Fixed16,
        now: u64,
    ) -> Ret<Option<Self>> {
        let Some(expected) = node.node.production_parent()? else {
            return Ok(None);
        };
        if node.transactions.maintained_heads().latest() != Some(expected) {
            return Ok(None);
        }
        let height = expected.parent.height.checked_add(1).ok_or_else(|| {
            errc(
                "chain_height_overflow",
                "selected head has no next block height",
            )
        })?;
        let codec = node.node.codec();
        let mint = codec.mint_params();
        let mainnet_history = codec.identity()
            == (
                mainnet::params::MAINNET_CHAIN_ID,
                Hash::from(mainnet::params::GENESIS_HASH),
            );
        let coinbase = production::coinbase(height, reward, message)?;
        let options = PackOptions {
            groups: production::packing_groups(height),
            max_transactions: mint.max_block_txs,
            max_bytes: mint.max_block_size,
            reserved_transactions: 1,
            reserved_bytes: coinbase.size(),
            author: Some(reward),
            now,
        };
        let ((mut header, target), packed) =
            node.transactions
                .pack_with(options, |head, previous, history| {
                    if head != expected {
                        return Err(errc(
                            chain::codes::READ_HEAD_CHANGED,
                            "canonical head changed before packing",
                        ));
                    }
                    production::next_header_with_params(
                        head.parent,
                        previous,
                        history,
                        now,
                        &mint,
                        mainnet_history,
                    )
                })?;
        let mut leaves = Vec::with_capacity(packed.transactions.len() + 1);
        leaves.push(coinbase.hash());
        leaves.extend(packed.transactions.iter().map(TxRef::hash));
        let merkle_branch = calculate_mrkl_prelude_modify(&leaves).into();
        header.tx_count = u32::try_from(leaves.len())
            .map_err(|_| errc("miner_block_size", "block transaction count overflow"))?;
        let template = Self {
            parent: packed.head,
            header,
            target,
            coinbase,
            transactions: packed.transactions.into(),
            merkle_branch,
            codec,
        };
        if node.node.production_parent()? != Some(expected) {
            return Ok(None);
        }
        Ok(Some(template))
    }

    pub fn parent(&self) -> HeadPosition {
        self.parent
    }

    pub fn target(&self) -> Hash {
        self.target
    }

    pub fn transactions(&self) -> &[base::TxRefOf<E>] {
        &self.transactions
    }

    pub fn merkle_branch(&self) -> &[Hash] {
        &self.merkle_branch
    }

    pub fn candidate(&self, coinbase_nonce: Hash, block_nonce: u32) -> (BlockHeader, CoinbaseTx) {
        let (mut header, coinbase) = self.with_nonces(coinbase_nonce, block_nonce);
        header.mrkl_root = calculate_mrkl_prelude_update(coinbase.hash(), &self.merkle_branch);
        (header, coinbase)
    }

    /// Seal the candidate with the originating codec. Submit it through
    /// Node::submit_produced_block for strict validation.
    pub fn seal(
        &self,
        coinbase_nonce: Hash,
        block_nonce: u32,
    ) -> Ret<NetworkBlock<HacashChain<E>>> {
        let (header, coinbase) = self.with_nonces(coinbase_nonce, block_nonce);
        let mut txs = Vec::with_capacity(self.transactions.len() + 1);
        txs.push(TxRef::from_transaction(
            Transaction::Prelude(coinbase),
            self.codec.address_policy().context(),
        )?);
        txs.extend(self.transactions.iter().cloned());
        self.codec.seal_block(Block { header, txs })
    }

    fn with_nonces(&self, coinbase_nonce: Hash, block_nonce: u32) -> (BlockHeader, CoinbaseTx) {
        let mut header = self.header;
        header.nonce = block_nonce;
        let mut coinbase = self.coinbase.clone();
        coinbase.miner_nonce = coinbase_nonce;
        (header, coinbase)
    }
}
