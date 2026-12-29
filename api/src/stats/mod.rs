//! Register mainnet supply, hash rate and mining pool queries.

use super::Head;
use api_service::{ChainQuery, Query};
use chain::ChainReader;
use mainnet::MainnetChain;
use protocol::{mainnet::state::MintStateRead, params::RewardTable};
use server::http::Routes;

mod hashrate;
mod pools;
mod supply;
use hashrate::hashrate;
use pools::Pools;
use supply::supply;

pub(super) fn register(routes: &mut Routes, reader: ChainReader<MainnetChain>) {
    let r = reader.clone();
    routes.register("/supply", false, move |params, _| {
        let q = Query(params);
        r.read_canonical(|head, state| {
            supply(
                head,
                MintStateRead::wrap(state),
                q.unit()?,
                q.include("groups"),
            )
        })
    });
    let r = reader.clone();
    routes.register("/hashrate", false, move |params, _| {
        r.read_canonical(|head, _| hashrate(head, &Query(params)))
    });
    let pools = Pools::default();
    routes.register("/block/pools", false, move |_, _| {
        reader.read_canonical(|head, _| pools.query(head))
    });
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use super::{hashrate::normalize, pools::Pools};
}
