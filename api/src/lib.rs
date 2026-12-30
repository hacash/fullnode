#![forbid(unsafe_code)]

mod catalog;
mod channel;
mod diamond;
mod events;
mod fee;
mod inscription;
#[cfg(feature = "mining")]
mod mining;
mod stats;
mod wallet;

use base::{corestate::CoreStateRead, types::TxProtocol};
use field::Amount;
use mainnet::{params, MainnetAction, MainnetChain, MainnetNode};
use node::{network::BlockAnnouncements, LocalChain};
use serde_json::json;
use server::http::Routes;
use std::sync::Arc;
use sys::{errf, Ret};

type Head<'a> = chain::ForkRead<'a, mainnet::Mainnet>;

fn block(head: &Head<'_>, height: u64) -> Ret<mainnet::BlockRef> {
    head.typed_block_at_height(height)?
        .ok_or_else(|| errf!("block {height} not found"))
}

pub use api::SubmitGate;
pub use events::PROFILE as RECEIPT_PROFILE;

#[derive(Default)]
pub struct Services {
    pub blocks: Option<BlockAnnouncements<LocalChain<MainnetChain>>>,
    pub relay: Option<node::network::TxRelay<LocalChain<MainnetChain>>>,
    #[cfg(feature = "mining")]
    pub block_miner: Option<Arc<miner::BlockMiner>>,
    #[cfg(feature = "mining")]
    pub diamond_miner: Option<Arc<miner::DiamondMiner>>,
    pub submit_gate: Option<SubmitGate>,
    pub log_delete_auth_hash: Option<String>,
}

/// Route families compiled into the host. Cargo may enable more features on this
/// dependency when a second consumer is built in the same invocation.
#[derive(Clone, Copy, Default)]
pub struct HostCapabilities {
    pub mining: bool,
}

impl HostCapabilities {
    fn active_miners(self, services: &Services) -> (bool, bool) {
        #[cfg(feature = "mining")]
        if self.mining {
            return (
                services.block_miner.is_some(),
                services.diamond_miner.is_some(),
            );
        }
        #[cfg(not(feature = "mining"))]
        let _ = services;
        (false, false)
    }
}

fn annotate(tx: &mainnet::TxRef, body: &mut serde_json::Value) {
    if let (3, Some(byte)) = (tx.tx().ty(), tx.tx().gas_max_byte()) {
        // Same mainnet cap and decoder as transaction execution.
        static RULES: std::sync::LazyLock<protocol::ProtocolParams> =
            std::sync::LazyLock::new(hacash_params::protocol_params);
        body["gas_budget"] = json!(RULES.effective_tx_gas_budget(byte));
    }
    if let Some(address) = tx.tx().actions().iter().find_map(|a| match a {
        MainnetAction::ContractDeploy(d) => Some(
            vmwire::rt::ContractAddress::calculate(
                &tx.tx().main(),
                &d.nonce,
                &mainnet::params::address_policy(),
            )
            .expect("mainnet contract role")
            .to_addr(),
        ),
        _ => None,
    }) {
        body["contract_address"] = json!(address.to_readable());
    }
}

pub fn routes(
    node: Arc<MainnetNode>,
    config: server::http::ServerConfig,
    services: Services,
    peers: impl Fn() -> usize + Send + Sync + 'static,
    peer_list: impl Fn() -> Vec<node::network::PeerInfo> + Send + Sync + 'static,
) -> Routes {
    routes_for_host(
        node,
        config,
        services,
        peers,
        peer_list,
        HostCapabilities {
            mining: cfg!(feature = "mining"),
        },
    )
}

/// An available route family stays mounted when its runtime service is disabled.
pub fn routes_for_host(
    node: Arc<MainnetNode>,
    config: server::http::ServerConfig,
    services: Services,
    peers: impl Fn() -> usize + Send + Sync + 'static,
    peer_list: impl Fn() -> Vec<node::network::PeerInfo> + Send + Sync + 'static,
    host: HostCapabilities,
) -> Routes {
    let reader = node.node.reader().clone();
    let txs = node.transactions.clone();
    let mut routes = api::routes();
    let max = config.max_size;
    routes.set_response_limit(max);
    let miners = host.active_miners(&services);
    let capabilities = json!({
        "block_miner":miners.0,
        "diamond_miner":miners.1,
        "receipt":reader.receipt_config().is_some(),
        "debug":config.debug_routes,
        "local_keys":config.listen_ip.is_loopback(),
        "max_size":max
    });
    api::console::register(&mut routes, peer_list, "Hacash", include_str!("console.js"));
    api::status(
        &mut routes,
        node.node.clone(),
        params::EACH_BLOCK_TARGET_TIME,
        events::PROFILE,
        max,
        peers,
        |params, state, height| {
            let mut fields = hvm_api::status(params, state, height)?;
            fields["api_versions"] = json!([1, 2]);
            Ok(fields)
        },
    );
    api::latest(&mut routes, reader.clone(), |state| {
        Ok(json!({
            "diamond_number":CoreStateRead::wrap(state).latest_diamond()?.map_or(0,|d|d.number.uint())
        }))
    });
    api::pool(&mut routes, txs.clone(), max);
    api::blocks::register(&mut routes, reader.clone(), max);
    api::accounts::register(&mut routes, reader.clone());
    let history =
        api_service::HistoryIndex::with_extensions(reader.clone(), hvm_api::check_receipt_event);
    api::transactions::register_indexed(
        &mut routes,
        history.clone(),
        txs.clone(),
        annotate,
        max,
        events::PROFILE,
    );
    api::events::register_indexed(&mut routes, history.clone(), events::PROFILE, max);
    let input = Arc::new(api_service::TxInput::new(
        node.node.codec(),
        node.node.max_tx_bytes(),
        wallet::validate,
    ));
    api::operations::register(
        &mut routes,
        node.node.clone(),
        txs.clone(),
        input.clone(),
        api::Wallet {
            relay: services.relay,
            local_keys: config.listen_ip.is_loopback(),
            build: wallet::build,
        },
        events::PROFILE,
        annotate,
        hvm_api::sandbox_trial,
    );
    hvm_api::register(
        &mut routes,
        reader.clone(),
        txs.trial_author(),
        hvm_api::CallConfig {
            debug_routes: config.debug_routes,
            call_fee: Amount::unit232(100_000_000_000),
            call_credit: Amount::unit232(10_000_000_000_000_000),
            main_call: |tx| {
                tx.tx().actions().iter().find_map(|a| match a {
                    MainnetAction::ContractMainCall(call) => Some(hvm_api::ContractMainCallLeg {
                        codeconf: call.codeconf.uint(),
                        codes: call.codes.as_ref().to_vec(),
                    }),
                    _ => None,
                })
            },
        },
        input,
    );
    if config.listen_ip.is_loopback() {
        if let Some(auth) = services.log_delete_auth_hash {
            let node = node.node.clone();
            hvm_api::register_delete(&mut routes, auth, move |height| {
                node.delete_events(height, vmwire::receipt::LOG.selector())
            });
        }
    }
    api::submit_block(
        &mut routes,
        node.node.clone(),
        services.blocks,
        services.submit_gate.clone(),
    );
    fee::register(&mut routes, node.clone());
    #[cfg(feature = "mining")]
    if host.mining {
        mining::register(
            &mut routes,
            node,
            services.block_miner,
            services.diamond_miner,
            services.submit_gate,
        );
        routes.recovery("/submit/diamondminer/success", "mint");
    }
    stats::register(&mut routes, history);
    channel::register(&mut routes, reader.clone());
    diamond::register(&mut routes, reader.clone(), txs);
    inscription::register(&mut routes, reader, max);
    routes.recovery("/contract/logs/delete", "height");
    routes.recovery("/submit/transaction", "hash");
    routes.recovery("/fee/raise", "hash");
    catalog::publish(&mut routes, capabilities);
    routes
}

mod derived;
pub use derived::derived_routes;

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use super::{stats::test_support::*, wallet::build};
}

#[cfg(test)]
mod billing_tests {
    use super::*;
    use base::types::{TxBuilder, TX_TYPE_2, TX_TYPE_3};

    #[test]
    fn gas_budget_uses_mainnet_cap_and_only_applies_to_type_three() {
        let describe = |kind, byte| {
            let mut tx =
                TxBuilder::standard_by(kind, field::Address::default(), Amount::zhu(1), 1).unwrap();
            tx.set_gas_max(byte).unwrap();
            let tx = tx.finalize(params::address_policy().context()).unwrap();
            let mut v = json!({});
            annotate(&tx, &mut v);
            v
        };
        let rules = hacash_params::protocol_params();
        assert!(describe(TX_TYPE_2, 0).get("gas_budget").is_none());
        assert_eq!(describe(TX_TYPE_3, 0)["gas_budget"], 0);
        assert_eq!(
            describe(TX_TYPE_3, 43)["gas_budget"],
            rules.decode_gas_budget(43)
        );
        assert_eq!(
            describe(TX_TYPE_3, 255)["gas_budget"],
            rules.cap_gas_budget()
        );
    }
}
