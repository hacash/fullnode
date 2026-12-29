//! Build, sign and submit a bid for the current diamond round.
//! The automatic worker calls the same [`DiamondBidder::step`] entry point.

mod automatic;
mod config;
pub(crate) mod strategy;
mod submit;
pub use automatic::DiamondAutoBidder;
pub use config::BidConfig;

use std::sync::atomic::AtomicBool;

use std::sync::{Arc, Mutex};

use base::types::{TxProtocol, TX_TYPE_2};
use chain::HeadPosition;
use field::{Address, Hash};
use mainnet::production::{self, DiamondRound, HacdMint};
use mainnet::{MainnetAction, MainnetChain, MainnetNode, TxRef};
use node::network::{RelayOutcome, TxRelay};
use node::transactions::TxSubmission;
use node::LocalChain;
use sys::{errc, Account, Ret};

pub struct BidReceipt {
    pub tx: TxRef,
    pub submission: TxSubmission,
    pub relay: Option<RelayOutcome>,
}

pub struct DiamondBidder {
    node: Arc<MainnetNode>,
    account: Account,
    address: Address,
    config: BidConfig,
    relay: Option<TxRelay<LocalChain<MainnetChain>>>,
    serial: Mutex<Option<(DiamondRound, Hash)>>,
    auto_running: AtomicBool,
}

impl DiamondBidder {
    pub fn new(
        node: Arc<MainnetNode>,
        account: Account,
        config: BidConfig,
        relay: Option<TxRelay<LocalChain<MainnetChain>>>,
    ) -> Ret<Self> {
        if relay
            .as_ref()
            .is_some_and(|relay| !relay.belongs_to(&node.node))
        {
            return Err(errc(
                "miner_bid_relay",
                "transaction relay belongs to another Node",
            ));
        }
        let address = Address::from(*account.address());
        Ok(Self {
            node,
            account,
            address,
            config,
            relay,
            serial: Mutex::new(None),
            auto_running: AtomicBool::new(false),
        })
    }

    pub(crate) fn address(&self) -> Address {
        self.address
    }

    pub(crate) fn node(&self) -> &MainnetNode {
        &self.node
    }

    pub fn reward(&self) -> Address {
        self.config.reward
    }

    pub(crate) fn current_round(&self) -> Ret<Option<(HeadPosition, DiamondRound)>> {
        let round = (|| {
            let Some(expected) = self.node.node.production_parent()? else {
                return Ok(None);
            };
            let read = self
                .node
                .node
                .reader()
                .with_head_state(|_, state| production::diamond_round(state))?;
            if read.position() != expected || self.node.node.production_parent()? != Some(expected)
            {
                return Ok(None);
            }
            Ok(Some((expected, read.result)))
        })();
        match round {
            Err(error) if chain::codes::is_read_race(&error) => Ok(None),
            result => result,
        }
    }
}

fn mint_action(tx: &TxRef) -> Option<&HacdMint> {
    if tx.tx().ty() != TX_TYPE_2 {
        return None;
    }
    match tx.tx().actions() {
        [MainnetAction::HacdMint(mint)] => Some(mint),
        _ => None,
    }
}

fn pending_height(head: HeadPosition) -> Ret<u64> {
    head.parent.height.checked_add(1).ok_or_else(|| {
        errc(
            "chain_height_overflow",
            "selected head has no next block height",
        )
    })
}

fn lock_error() -> sys::Error {
    errc("miner_bid_lock", "diamond bidding lock poisoned")
}
