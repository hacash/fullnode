//! Render validated settings, retaining the input representation where needed.

use super::{settings::COLLECTIONS, IniPresentation};
use crate::FullnodeConfig;
use app::config::Config;

pub(super) fn print_config(host: &FullnodeConfig, config: &Config, presentation: &IniPresentation) {
    let plan = &host.storage;
    let p2p = host.p2p.config();
    #[cfg(feature = "mining")]
    let quoted_message = ini_quote_value(&presentation.message);
    let capacities = host
        .pool_groups
        .iter()
        .map(|group| {
            let capacity = if group.max_transactions == usize::MAX {
                0
            } else {
                group.max_transactions
            };
            capacity.to_string()
        })
        .collect::<Vec<_>>()
        .join(", ");
    println!(
                "# Effective storage: {}\n{}\n\n[txpool]\n# Normal and HACD capacities (0 means unlimited).\nmaxs = {}\nmin_fee_purity = {}\n\n[chain]\nsupply_audit = {}\nheight_max = {}\nunstable_block = {}\nfast_sync = {}\nside_tree_capacity = {}\nrecent_blocks = {}\naverage_fee_purity = {}\ndiamond_form = {}\n\n[display]\nquiet = {}\nshow_miner_name = {}",
                plan.name(),
                config.supported(plan.backend()),
                capacities,
                host.minimum_fee_purity,
                host.chain.supply_audit,
                host.chain.options.height_max.unwrap_or(0),
                host.chain.unstable_block,
                p2p.fast_sync,
                host.chain.options.side_tree_capacity,
                host.chain.options.recent_blocks,
                host.chain.options.average_fee_purity,
                host.chain.diamond_form,
                !host.display.enable,
                host.display.show_miner_name,
            );
    #[cfg(feature = "http-api")]
    {
        let server = host.server;
        println!(
        "\n[server]\nenable = {}\nlisten_ip = {}\nlisten_port = {}\nmax_size = {}\ndebug_routes = {}",
        server.enable, server.listen_ip, server.listen_port, server.max_size, server.debug_routes
    );
    }
    let receipt = &presentation.receipt_config;
    println!(
        "\n[receipt]\nopen_height = {}\nkeep_blocks = {}",
        receipt.open_height, receipt.keep_blocks,
    );
    for &(name, flags) in COLLECTIONS {
        println!("\n[{name}]");
        for &(key, group) in flags {
            println!("{key} = {}", receipt.features.any(group));
        }
    }
    #[cfg(feature = "mining")]
    host.mining.print(&quoted_message);
    println!(
        "\n# Effective P2P download window = {}",
        p2p.effective_sync_window()
    );
    println!(
        concat!(
            "\n[p2p]\noffline = {}\nlisten_ip = {}\nlisten_port = {}",
            "\nblock_queue_cap = {}\nsync_window = {}\nsync_max_blocks = {}",
            "\nsync_max_bytes = {}\nserve_max_blocks = {}\nserve_max_bytes = {}\nboot_nodes = {}\nnode_name = {}",
            "\ndisable_discovery = {}\noutbound_only = {}\nignore_stable_nodes = {}",
            "\nbackbone_peers = {}\noffshoot_peers = {}"
        ),
        !p2p.enable,
        p2p.listen_ip,
        p2p.listen_port,
        p2p.block_queue_cap,
        p2p.sync_window,
        p2p.sync_max_blocks,
        p2p.sync_max_bytes,
        p2p.serve_max_blocks,
        p2p.serve_max_bytes,
        if p2p.boot_nodes.is_empty() {
            "\"\"".into()
        } else {
            p2p.boot_nodes.join(", ")
        },
        ini_quote_value(&p2p.node_name),
        !p2p.find_nodes,
        !p2p.accept_nodes,
        !p2p.use_stable_nodes,
        p2p.backbone_peers,
        p2p.offshoot_peers
    );
}

fn ini_quote_value(value: &str) -> String {
    // INI preserves literal backslashes and does not decode Rust escapes.
    for quote in ['"', '\''] {
        let quoted = format!("{quote}{value}{quote}");
        let line = format!("value = {quoted}");
        if sys::ini::Ini::parse(&line)
            .is_ok_and(|mut ini| ini.take("default").take("value") == Some(value))
        {
            return quoted;
        }
    }
    // A value that required bare syntax was already accepted by the parser.
    value.to_owned()
}
