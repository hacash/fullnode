//! Mainnet issuance and destruction, with exact HAC reconciliation.
mod audit;
pub use audit::{Audit, AuditReport};
use base::corestate::HacReconciliation;
use field::Amount;
use protocol::params::RewardTable;
use sys::{errf, Ret};

/// Online reconciliation needs only the ledger record and the scanned holdings.
pub fn audit_keys() -> [Vec<u8>; 1] {
    [HacReconciliation::KEY.to_vec()]
}

pub struct Supply {
    pub reward: u128,
    pub exact: HacReconciliation,
    /// Excludes the initial distribution, as in the public supply API.
    pub circulation: Amount,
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

/// Accounting must also work when statistical tables are absent.
pub fn calculate(
    height: u64,
    table: &RewardTable,
    state: &dyn base::state::StateRead,
) -> Ret<Supply> {
    let reward = rewards(height, table)?;
    let exact = HacReconciliation::read(state)?;
    let circulation = Amount::coin_u128(reward, field::UNIT_238)
        .add_exact(&exact.channel_interest)?
        .sub_exact(&exact.protocol_burn)?
        .sub_exact(&exact.blackhole_burn)?
        .sub_exact(&exact.miner_precision_burn)?;
    Ok(Supply {
        reward,
        exact,
        circulation,
    })
}
