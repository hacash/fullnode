//! Chain-neutral API surface of a Hacash-derived host. Wallet construction,
//! privileged operations and dedicated mainnet services are registered only
//! by hosts which explicitly supply those capabilities.
use api::EventProfile;
use base::types::TxProtocol;
use mainnet::{HacashChain, HacashEngine, HacashNode};
use node::{
    network::{BlockAnnouncements, TxRelay},
    LocalChain,
};
use serde_json::json;
use server::http::Routes;
use std::sync::Arc;

pub fn derived_routes<E: HacashEngine>(
    node: Arc<HacashNode<E>>,
    max: usize,
    peers: impl Fn() -> usize + Send + Sync + 'static,
    blocks: Option<BlockAnnouncements<LocalChain<HacashChain<E>>>>,
    relay: Option<TxRelay<LocalChain<HacashChain<E>>>>,
) -> Routes
where
    E::Action: base::ActionDescribe,
{
    let mut routes = api::routes();
    routes.set_response_limit(max);
    let reader = node.node.reader().clone();
    let txs = node.transactions.clone();
    let events = EventProfile::default();
    let codec = node.node.codec();
    api::status(
        &mut routes,
        node.node.clone(),
        codec.mint_params().each_block_target_time,
        events,
        max,
        peers,
        |_, _, _| Ok(json!({})),
    );
    api::latest(&mut routes, reader.clone(), |_| Ok(json!({})));
    api::pool(&mut routes, txs.clone(), max);
    api::blocks::register(&mut routes, reader.clone(), max);
    api::accounts::register(&mut routes, reader.clone());
    let history = api_service::HistoryIndex::new(reader.clone());
    api::transactions::register_indexed(
        &mut routes,
        history.clone(),
        txs.clone(),
        |_, _| {},
        max,
        events,
    );
    api::events::register_indexed(&mut routes, history, events, max);
    api::submit_block(&mut routes, node.node.clone(), blocks, None);
    let input = Arc::new(api::TxInput::new(codec, node.node.max_tx_bytes(), |tx| {
        mainnet_tx::check_user_tx_type(tx.tx().ty())
    }));
    api::operations::register_submission(&mut routes, input, txs, relay);
    routes.recovery("/submit/transaction", "hash");
    routes.enable_v2();
    routes
}
