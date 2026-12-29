hacash_params::mainnet_actions! {
    bind: hvm::bind_actions,
    enum: MainnetAction,
    bindings: MainnetBinding,
    tx_ext: hvm::HvmTx,
    host: true,
    exec_params: protocol::exec::exec_params,
    exec: { HacdMint = crate::execution::diamond_mint::execute_hacd_mint },
}

#[cfg(feature = "execute")]
const _: () = hvm::hosts::assert_hosts(MainnetAction::HOST_ACTIONS);
