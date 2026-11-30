//! Deployment vocabulary shared by the test frontend, the call/gas prelude
//! and the run backend: the default fee/gas/timestamp constants and the
//! protocol-cost estimators. (BTP T6: the old call-track plan shapes —
//! `DeployPlan` / `DeployTarget` / `PreparedRun` — are gone; ONE planner
//! lives in `testrt_front::PreludeCtx` now. The constants and the
//! estimators keep their corpus-facing signatures.)

use field::{Address, Amount};

/// Fee for assembled transactions (per gas unit pricing base). 1:240 = 1 zhu.
pub const DEFAULT_FEE_TEXT: &str = "1:240";
/// `--gas-max` default byte.
pub const DEFAULT_GAS_MAX: u8 = 17;
/// Timestamps advance one per transaction from this base (fixed input →
/// fixed hashes).
pub const DEFAULT_BASE_TIMESTAMP: u64 = 1735689600; // 2025-01-01T00:00:00Z

/// Protocol-cost estimate for a simulated deploy — the same full-price
/// iterative estimator the `build` command uses, so test deploys pay what
/// real ones would (the chain checks sufficiency, not the exact figure).
pub fn estimate_deploy_cost(
    sto: &vm::contract::ContractSto,
    fee: &Amount,
    nonce: u32,
    argv: &[u8],
) -> Amount {
    const SAFETY_NUM: u128 = 103;
    const SAFETY_DEN: u128 = 100;
    const MAX_ITERS: usize = 6;
    let charge_bytes = vm::action::contract_deploy_charge_bytes(sto) as u128;
    if charge_bytes == 0 {
        return Amount::zero();
    }
    // Pin (T6 pinned semantics): simulated deploys pay the minimum lawful deposit -
    // the `period_floor` (10) storage periods — plus the same 3% headroom
    // the CLI estimator uses. Full-price (10000-period) deposits would ask
    // tens of thousands of HAC for small test contracts; tests that care
    // about rent semantics use `advance` and the recover branch instead.
    let periods = hacash_params::MAINNET_PARAMS
        .protocol
        .vm
        .contract_storage_fee
        .period_floor as u128;
    let mut cur = Amount::unit232(1);
    let mut best_need: u128 = 0;
    for _ in 0..MAX_ITERS {
        let act = vm::action::ContractDeploy {
            protocol_cost: cur.clone(),
            nonce: field::Uint4::from(nonce),
            construct_argv: field::BytesW2::from(argv.to_vec()).unwrap_or_default(),
            contract: sto.clone(),
            ..Default::default()
        };

        // Build the pricing transaction inline (fee purity depends on the
        // fee amount's unit), exactly like the CLI estimator.
        let acc = sys::Account::create_by_password("123456").unwrap();
        let addr = Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap();
        let mut pricing_tx = protocol::tx_std::StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            addr,
            fee.clone(),
            0,
        );
        pricing_tx.push_action_in(std::sync::Arc::new(act));
        pricing_tx.gas_max = field::Uint1::from(8);
        pricing_tx.fill_sign_account(&acc).unwrap();
        let fee_purity = hacash_params::MAINNET_PARAMS
            .protocol
            .vm
            .effective_fee_purity(0, pricing_tx.type3_fee_purity())
            as u128;
        let mut need = fee_purity
            .saturating_mul(charge_bytes)
            .saturating_mul(periods);
        need = need
            .saturating_mul(SAFETY_NUM)
            .saturating_add(SAFETY_DEN - 1)
            / SAFETY_DEN;
        if need > best_need {
            best_need = need;
        }
        let next = base::settlement_amount(best_need.max(1));
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Protocol-cost estimate for a simulated contract update (FIX WP10 F10.1).
///
/// Same iterative full-price estimator as [`estimate_deploy_cost`] — the chain
/// checks sufficiency, not the exact figure — but the billable bytes are the
/// **edit payload** (`ContractEdit::size()`), which is exactly what
/// `contract_update_execute` charges (`enforce_contract_storage_fee(ctx,
/// edit.size(), ..)`). The action carries the target address so the pricing
/// transaction is wire-identical to the real update tx for purity purposes.
pub fn estimate_update_cost(
    edit: &vm::contract::ContractEdit,
    address: Address,
    fee: &Amount,
) -> Amount {
    const SAFETY_NUM: u128 = 103;
    const SAFETY_DEN: u128 = 100;
    const MAX_ITERS: usize = 6;
    let charge_bytes = field::Encode::size(edit) as u128;
    if charge_bytes == 0 {
        return Amount::zero();
    }
    // Same pin as the deploy estimator: the simulated update pays the minimum
    // lawful deposit (the `period_floor` storage periods) plus 3% headroom.
    let periods = hacash_params::MAINNET_PARAMS
        .protocol
        .vm
        .contract_storage_fee
        .period_floor as u128;
    let mut cur = Amount::unit232(1);
    let mut best_need: u128 = 0;
    for _ in 0..MAX_ITERS {
        let mut act = vm::action::ContractUpdate::new();
        act.protocol_cost = cur.clone();
        act.address = address;
        act.edit = edit.clone();

        let acc = sys::Account::create_by_password("123456").unwrap();
        let addr = Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap();
        let mut pricing_tx = protocol::tx_std::StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            addr,
            fee.clone(),
            0,
        );
        pricing_tx.push_action_in(std::sync::Arc::new(act));
        pricing_tx.gas_max = field::Uint1::from(8);
        pricing_tx.fill_sign_account(&acc).unwrap();
        let fee_purity = hacash_params::MAINNET_PARAMS
            .protocol
            .vm
            .effective_fee_purity(0, pricing_tx.type3_fee_purity())
            as u128;
        let mut need = fee_purity
            .saturating_mul(charge_bytes)
            .saturating_mul(periods);
        need = need
            .saturating_mul(SAFETY_NUM)
            .saturating_add(SAFETY_DEN - 1)
            / SAFETY_DEN;
        if need > best_need {
            best_need = need;
        }
        let next = base::settlement_amount(best_need.max(1));
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

#[cfg(test)]
mod plan_tests {
    use super::*;

    #[test]
    fn fee_and_gas_defaults_parse() {
        assert!(Amount::from(DEFAULT_FEE_TEXT).is_ok());
        assert_eq!(DEFAULT_GAS_MAX, 17);
    }

    /// FIX WP10 F10.1: the update estimator mirrors the deploy one, with the
    /// billable size being `ContractEdit::size()` (the executor's
    /// `edit.size()` charge). A real edit yields a positive lawful deposit,
    /// and a bigger edit cannot be cheaper.
    #[test]
    fn update_cost_follows_the_edit_payload_size() {
        let fee = Amount::from(DEFAULT_FEE_TEXT).unwrap();
        let mut addr_bytes = [1u8; Address::SIZE];
        addr_bytes[0] = 0x01;
        let address = Address::from(addr_bytes);
        let empty = vm::contract::ContractEdit::default();
        let empty_cost = estimate_update_cost(&empty, address, &fee);
        let mut edit = vm::contract::ContractEdit::default();
        edit.new_revision = field::Uint2::from(1u16);
        let mut one = [1u8; Address::SIZE];
        one[3] = 2;
        edit.library_add = field::ListW1::from(vec![
            vm::ContractAddress::from_addr(Address::from(one)).unwrap(),
        ])
        .unwrap();
        let small = estimate_update_cost(&edit, address, &fee);
        assert!(small.is_positive());
        assert!(small >= empty_cost, "a larger payload cannot be cheaper");
        let mut two = [1u8; Address::SIZE];
        two[3] = 3;
        edit.library_add = field::ListW1::from(vec![
            vm::ContractAddress::from_addr(Address::from(one)).unwrap(),
            vm::ContractAddress::from_addr(Address::from(two)).unwrap(),
        ])
        .unwrap();
        let big = estimate_update_cost(&edit, address, &fee);
        assert!(big >= small, "a larger payload cannot be cheaper");
    }
}
