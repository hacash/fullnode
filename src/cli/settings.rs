//! Decode chain, pool, network, HTTP, VM and receipt options from INI sections.

use super::{IniPresentation, ReceiptDefaults};
#[cfg(feature = "mining")]
use crate::MiningConfig;
use crate::{ChainSettings, DisplayConfig, FullnodeSettings};
use engine::receipts::{self, ReceiptConfig};
use sys::{ini::Ini, Ret};

pub(super) fn parse_settings(
    ini: &mut Ini<'_>,
    warnings: &mut Vec<String>,
    receipt_defaults: ReceiptDefaults,
) -> Ret<(FullnodeSettings, IniPresentation)> {
    let mut settings = FullnodeSettings::memory();
    let mut chain = ini.take("chain");
    let supply_audit = chain.flag("supply_audit", settings.chain.supply_audit)?;
    let unstable_block = chain.value("unstable_block", settings.chain.unstable_block)?;
    let fast_sync = chain.flag("fast_sync", settings.p2p.fast_sync)?;
    let side_tree_capacity = chain.value(
        "side_tree_capacity",
        settings.chain.options.side_tree_capacity,
    )?;
    if fast_sync {
        warnings.push("[chain].fast_sync trusts the peer-supplied historical block hash sequence; historical consensus validation may be skipped".into());
    }
    let height_max = chain.value("height_max", 0u64)?;
    chain.finish()?;

    let mut display = ini.take("display");
    let enable_display = display.flag("enable", true)?;
    let recent_blocks = display.flag("recent_blocks", settings.chain.options.recent_blocks)?;
    let average_fee_purity = display.flag(
        "average_fee_purity",
        settings.chain.options.average_fee_purity,
    )?;
    let show_miner_name = display.flag("show_miner_name", settings.display.show_miner_name)?;
    display.finish()?;

    let mut vm = ini.take("vm");
    let auth = vm.take("log_delete_auth_hash");
    #[cfg(feature = "http-api")]
    {
        settings.log_delete_auth_hash = auth.map(str::to_owned);
    }
    #[cfg(not(feature = "http-api"))]
    if auth.is_some_and(|s| !s.is_empty()) {
        return Err(sys::errf!("log deletion requires the http-api feature"));
    }
    vm.finish()?;
    let (receipt_enable, receipt_config) = parse_receipt(ini, receipt_defaults)?;
    let mut mint = ini.take("mint");
    if mint.value("chain_id", crate::MAINNET_CHAIN_ID)? != crate::MAINNET_CHAIN_ID
        || !mint.flag("diamond_form", true)?
    {
        return Err(sys::errf!(
            "mainnet requires chain_id=0 and diamond_form=true"
        ));
    }
    mint.finish()?;
    #[cfg(feature = "mining")]
    let message = {
        let (mining, message) = MiningConfig::parse(ini)?;
        settings.mining = mining;
        message
    };
    #[cfg(not(feature = "mining"))]
    {
        let mut miner = ini.take("miner");
        let mut diamond = ini.take("diamond_miner");
        if miner.flag("enable", false)?
            || diamond.flag("enable", false)?
            || diamond.flag("auto_bid", false)?
        {
            return Err(sys::errf!(
                "mining and auto bidding require the mining feature"
            ));
        }
        for key in ["reward", "message", "refresh_after_secs"] {
            miner.take(key);
        }
        for key in [
            "reward",
            "bid_rewards",
            "bid_password",
            "bid_min",
            "bid_max",
            "bid_step",
        ] {
            diamond.take(key);
        }
        miner.finish()?;
        diamond.finish()?;
    }
    let mut section = ini.take("txpool");
    for (index, value) in section.list("maxs").enumerate() {
        let capacity = value
            .parse::<usize>()
            .map_err(|_| section.invalid("maxs"))?;
        match index {
            0 => settings.pool.normal = Some(capacity),
            1 => settings.pool.diamond = Some(capacity),
            2 => warnings
                .push("[txpool].maxs entries after the two mainnet groups are ignored".into()),
            _ => {}
        }
    }
    settings.minimum_fee_purity = section.value("min_fee_purity", settings.minimum_fee_purity)?;
    if settings.minimum_fee_purity < 1_000_000 {
        warnings
            .push("[txpool].min_fee_purity uses u232 per byte. Verify legacy u238 values".into());
    }
    section.finish()?;

    let mut section = ini.take("server");
    #[cfg(not(feature = "http-api"))]
    {
        if section.flag("enable", false)? {
            return Err(sys::errf!("HTTP server requires the http-api feature"));
        }
        for key in ["listen_ip", "listen_port", "max_size", "debug_routes"] {
            section.take(key);
        }
        section.finish()?;
    }
    #[cfg(feature = "http-api")]
    {
        let server = &mut settings.server;
        server.enable = section.flag("enable", server.enable)?;
        server.listen_ip = section.value("listen_ip", server.listen_ip)?;
        server.listen_port = section.value("listen_port", server.listen_port)?;
        server.max_size = section.value("max_size", server.max_size)?;
        server.debug_routes = section.flag("debug_routes", false)?;
        section.finish()?;
    }

    let mut section = ini.take("p2p");
    let mut p2p = settings.p2p;
    p2p.fast_sync = fast_sync;
    p2p.enable = section.flag("enable", p2p.enable)?;
    p2p.listen_ip = section.value("listen_ip", p2p.listen_ip)?;
    p2p.listen_port = section.value("listen_port", p2p.listen_port)?;
    p2p.block_queue_cap = section.value("block_queue_cap", p2p.block_queue_cap)?;
    // Keep existing operator configurations bootable during the migration.
    if section.take("max_ancestor_num").is_some() {
        warnings.push(
            "[p2p].max_ancestor_num is ignored. Fork probes use the chain's unstable depth.".into(),
        );
    }
    let boot_nodes = section.take("boot_nodes");
    p2p.sync_window = section.value("sync_window", p2p.sync_window)?;
    p2p.sync_max_blocks = section.value("sync_max_blocks", p2p.sync_max_blocks)?;
    p2p.sync_max_bytes = section.value("sync_max_bytes", p2p.sync_max_bytes)?;
    p2p.serve_max_blocks = section.value("serve_max_blocks", p2p.serve_max_blocks)?;
    p2p.serve_max_bytes = section.value("serve_max_bytes", p2p.serve_max_bytes)?;
    p2p.node_name = section.take("node_name").unwrap_or_default().into();
    p2p.find_nodes = section.flag("find_nodes", p2p.find_nodes)?;
    if let Some(boot_nodes) = boot_nodes {
        p2p.boot_nodes = boot_nodes
            .split(',')
            .map(str::trim)
            .filter(|node| !node.is_empty())
            .map(str::to_owned)
            .collect();
    } else if !p2p.find_nodes {
        p2p.boot_nodes.clear();
    }
    p2p.accept_nodes = section.flag("accept_nodes", p2p.accept_nodes)?;
    p2p.use_stable_nodes = section.flag("use_stable_nodes", p2p.use_stable_nodes)?;
    p2p.backbone_peers = section.value("backbone_peers", p2p.backbone_peers)?;
    p2p.offshoot_peers = section.value("offshoot_peers", p2p.offshoot_peers)?;
    section.finish()?;
    settings.chain = ChainSettings {
        supply_audit,
        unstable_block,
        options: chain::ChainOptions {
            height_max: (height_max != 0).then_some(height_max),
            side_tree_capacity,
            recent_blocks,
            average_fee_purity,
        },
    };
    settings.p2p = p2p;
    settings.display = DisplayConfig {
        enable: enable_display,
        show_miner_name,
    };
    Ok((
        settings,
        IniPresentation {
            #[cfg(feature = "mining")]
            message,
            receipt_enable,
            receipt_config,
        },
    ))
}

type CollectionFlag = (&'static str, &'static [receipts::Selector], bool);

/// Single source of truth for parsing and printing canonical collection groups.
pub(super) const COLLECTIONS: &[(&str, &[CollectionFlag])] = &[
    (
        "receipt.collect",
        &[
            ("gas", receipts::GAS, true),
            ("fee", receipts::FEE, false),
            ("gas_fee", receipts::GAS_FEE, false),
            ("reward", receipts::REWARD, false),
            ("burn", receipts::BURN, false),
            ("ast", receipts::AST, true),
            ("transfer", receipts::TRANSFER, true),
            ("tex", receipts::TEX, true),
            ("channel", mainnet::receipt::CHANNEL, false),
            ("asset_create", mainnet::receipt::ASSET_CREATE, false),
            ("log", receipts::LOG, false),
        ],
    ),
    (
        "receipt.collect.hvm",
        &[
            ("log", mainnet::receipt::CONTRACT_LOG, true),
            ("maincall_return", mainnet::receipt::MAINCALL_RETURN, true),
        ],
    ),
    (
        "receipt.collect.hacd",
        &[
            ("mint", mainnet::receipt::DIAMOND_MINT, false),
            ("inscription", mainnet::receipt::INSCRIPTION, false),
        ],
    ),
];

pub(super) fn parse_receipt(
    ini: &mut Ini<'_>,
    defaults: ReceiptDefaults,
) -> Ret<(bool, ReceiptConfig)> {
    let collect_all = defaults == ReceiptDefaults::All;
    let mut section = ini.take("receipt");
    let enable = section.flag("enable", collect_all)?;
    let open_height = section.value("open_height", 0)?;
    let keep_blocks = section.value("keep_blocks", 0)?;
    section.finish()?;
    let mut selected = Vec::new();
    let mut declared = std::collections::HashSet::new();
    for &(name, flags) in COLLECTIONS {
        let mut section = ini.take(name);
        let core = if name == "receipt.collect" {
            match section.take("core") {
                Some("true" | "1") => Some(true),
                Some("false" | "0") => Some(false),
                Some(_) => return Err(section.invalid("core")),
                None => None,
            }
        } else {
            None
        };
        for &(key, group, default) in flags {
            if group.iter().any(|selector| !declared.insert(*selector)) {
                return Err(sys::errf!(
                    "duplicate receipt event selector in [{name}].{key}"
                ));
            }
            let default = collect_all || default;
            let default = match key {
                "gas" | "fee" | "gas_fee" | "reward" | "burn" => core.unwrap_or(default),
                _ => default,
            };
            if section.flag(key, default)? {
                selected.extend_from_slice(group);
            }
        }
        section.finish()?;
    }
    Ok((
        enable,
        ReceiptConfig {
            open_height,
            keep_blocks,
            features: receipts::Features::new(selected),
        },
    ))
}
