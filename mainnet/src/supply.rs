//! Mainnet issuance and destruction, expressed in unit 238.
use base::corestate::BaseTotal;
use field::Amount;
use protocol::{
    mainnet::state::{MintStateRead, MintTotal},
    params::RewardTable,
};
use sys::{errf, Ret};

/// Point reads needed before the audit scans all logical state rows.
pub fn audit_keys() -> [Vec<u8>; 2] {
    [
        base::corestate::base_total_key().to_vec(),
        MintStateRead::TOTAL_KEY.to_vec(),
    ]
}

pub struct Supply {
    pub base: BaseTotal,
    pub mint: MintTotal,
    pub reward: u128,
    pub burned: u128,
    pub interest: u128,
    /// Excludes the initial distribution, as in the public supply API.
    pub circulation: u128,
}

pub(crate) fn genesis_balances() -> [(&'static str, Amount); 5] {
    [
        ("12vi7DEZjh6KrK5PVmmqSgvuJPCsZMmpfi", Amount::small(12, 244)),
        ("1LsQLqkd8FQDh3R7ZhxC5fndNf92WfhM19", Amount::small(1, 244)),
        ("1NUgKsTgM6vQ5nxFHGz1C4METaYTPgiihh", Amount::small(1, 244)),
        ("1HVMPyUt3ZR3JCyGA5p2ptCvusZsiX6YV9", Amount::coin(549, 244)),
        ("1FSse2degBjVAAiiMzC36t6NgzjeUkxopG", Amount::coin(527, 244)),
    ]
}

pub fn genesis_allocation() -> Ret<u128> {
    genesis_balances()
        .into_iter()
        .map(|(_, value)| value.to_unit_u128_exact(field::UNIT_238))
        .sum()
}

// The active reward table is descending. Count [1, tip] to exclude genesis.
fn rewards(height: u64, table: &RewardTable) -> Ret<u128> {
    let mut end = height
        .checked_add(1)
        .ok_or_else(|| errf!("height overflow"))?;
    let mut total = 0u128;
    for &(start, amount) in &table.steps {
        let first = start.max(1);
        if first < end {
            total += u128::from(end - first) * u128::from(amount);
            end = first;
        }
    }
    Amount::coin_u128(total, field::UNIT_MEI).to_238_u128()
}

pub fn calculate(height: u64, table: &RewardTable, state: MintStateRead<'_>) -> Ret<Supply> {
    let b = state.get_base_total()?;
    let m = state.get_mint_total()?;
    let reward = rewards(height, table)?;
    // Diamond bidding is already included in the 90% transaction fee burn.
    let burned = b.tx_fee_burn90_238.uint()
        + m.diamond_insc_burn_238.uint()
        + b.ast_vm_gas_burn_238.uint()
        + m.asset_issue_burn_238.uint()
        + b.contracts.protocol_cost_burn_238.uint();
    let interest = u128::from(m.channel_interest_238.uint());
    let circulation = (reward + interest)
        .checked_sub(burned + b.blackhole_hac_burn_238.uint())
        .ok_or_else(|| errf!("invalid circulation totals"))?;
    Ok(Supply {
        base: b,
        mint: m,
        reward,
        burned,
        interest,
        circulation,
    })
}
