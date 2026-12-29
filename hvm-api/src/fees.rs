use std::sync::Arc;

use base::params::ParamTable;
use base::state::StateRead;
use chain::{ChainConfig, ChainReader};
use hvm::budget::{preview_contract_storage_budget, ContractStorageFeeConfig};
use hvm::contract_vm::{
    contract_protocol_cost_min, ContractStorageFreeBytes, ContractStorageOperation,
    VmFeePurityParams,
};
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::Ret;

use api_service::Query;

#[derive(serde::Serialize)]
struct StorageFee<'a> {
    enabled: bool,
    rule_version: u8,
    activation_height: Option<u64>,
    head_height: u64,
    pending_height: u64,
    target_capacity_blocks: u64,
    capacity: u128,
    rate: u128,
    remaining: u128,
    p_min: u64,
    p_max: u64,
    periods: u64,
    k_max: u64,
    next_block_quota: u128,
    next_remaining_lo: u128,
    next_remaining_hi: u128,
    next_periods_lo: u64,
    next_periods_hi: u64,
    schedule: &'a [(u64, u64)],
    charge_bytes: usize,
    raw_charge_bytes: usize,
    deploy_free_bytes: u64,
    update_free_bytes: u64,
    fee_purity_unit: u8,
    #[serde(serialize_with = "api_service::decimal")]
    fee_purity_floor: u64,
    fee_full_u232: String,
    fee_discount_u232: Option<String>,
}

pub struct Pricing {
    cfg: Arc<ContractStorageFeeConfig>,
    floor: u64,
    free_bytes: ContractStorageFreeBytes,
    capacity: u128,
    rate: u128,
    remaining: u128,
    quota: u128,
}

impl Pricing {
    #[cfg(feature = "test-support")]
    pub fn fixed(floor: u64, free_bytes: ContractStorageFreeBytes) -> Self {
        Self {
            cfg: Arc::new(ContractStorageFeeConfig::disabled()),
            floor,
            free_bytes,
            capacity: 0,
            rate: 0,
            remaining: 0,
            quota: 0,
        }
    }

    fn read(params: &ParamTable, state: &dyn StateRead, height: u64) -> Ret<Self> {
        let cfg = params.get_shared::<ContractStorageFeeConfig>()?;
        let floor = params.get_shared::<VmFeePurityParams>()?.floor_at(height);
        let free_bytes = ContractStorageFreeBytes::read(params)?;
        let budget = preview_contract_storage_budget(state, &cfg, height)?;
        Ok(Self {
            cfg,
            floor,
            free_bytes,
            capacity: budget.map_or(0, |b| b.capacity),
            rate: budget.map_or(0, |b| b.rate),
            remaining: budget.map_or(0, |b| b.remaining_start),
            quota: budget.map_or(0, |b| b.quota),
        })
    }

    fn periods(&self, remaining: u128) -> Ret<u64> {
        let max = self.cfg.store_perm_periods_max;
        if self.cfg.is_disabled() {
            return Ok(max);
        }
        self.cfg.discount_periods(remaining, self.capacity, max)
    }

    pub fn quote(
        &self,
        height: u64,
        raw_bytes: usize,
        operation: Option<ContractStorageOperation>,
    ) -> Ret<Value> {
        let cfg = &self.cfg;
        let bytes = operation.map_or(raw_bytes, |op| self.free_bytes.billed_bytes(op, raw_bytes));
        let enabled = cfg.is_active_at(height);
        let periods = self.periods(self.remaining)?;
        let price = |count| -> Ret<String> {
            Ok(contract_protocol_cost_min(self.floor, bytes, count)?
                .to_232_u128()?
                .to_string())
        };
        let discount = if enabled && bytes as u128 <= self.quota {
            Some(price(periods)?)
        } else {
            None
        };
        // A fully spent quota gives the lowest remaining balance and highest price.
        let lo = (self.remaining - self.quota)
            .saturating_add(self.rate)
            .min(self.capacity);
        let hi = self.remaining.saturating_add(self.rate).min(self.capacity);
        Ok(json!(StorageFee {
            enabled,
            rule_version: cfg.rule_version,
            activation_height: enabled.then_some(0),
            head_height: height - 1,
            pending_height: height,
            target_capacity_blocks: cfg.target_capacity_blocks,
            capacity: self.capacity,
            rate: self.rate,
            remaining: self.remaining,
            p_min: cfg.period_floor,
            p_max: cfg.store_perm_periods_max,
            periods,
            k_max: cfg.max_block_discount_bytes,
            next_block_quota: self.quota,
            next_remaining_lo: lo,
            next_remaining_hi: hi,
            next_periods_lo: self.periods(hi)?,
            next_periods_hi: self.periods(lo)?,
            schedule: &cfg.supplement_schedule,
            charge_bytes: bytes,
            raw_charge_bytes: raw_bytes,
            deploy_free_bytes: self.free_bytes.deploy,
            update_free_bytes: self.free_bytes.update,
            fee_purity_unit: field::UNIT_SHUO,
            fee_purity_floor: self.floor,
            fee_full_u232: price(cfg.store_perm_periods_max)?,
            fee_discount_u232: discount
        }))
    }
}

pub fn status(params: &ParamTable, state: &dyn StateRead, height: u64) -> Ret<Value> {
    let pricing = Pricing::read(params, state, height)?;
    Ok(json!({
        "vm": "enabled",
        "vm_fee_purity_unit": field::UNIT_SHUO,
        "vm_fee_purity_floor": pricing.floor.to_string(),
        "vm_contract_store_perm_periods": pricing.cfg.store_perm_periods_max,
        "vm_contract_storage_enabled": pricing.cfg.is_active_at(height),
        "vm_contract_storage_periods": pricing.periods(pricing.remaining)?
    }))
}

pub(super) fn register<C: ChainConfig + 'static>(routes: &mut Routes, reader: ChainReader<C>) {
    routes.register("/contract/storage_fee", false, move |params, _| {
        let query = Query(params);
        // When operation is supplied, charge_bytes is the raw deploy size
        // including overhead, or the serialized update edit size.
        let bytes = query.parse("charge_bytes")?.unwrap_or(0);
        let operation = match query.get("operation") {
            None => None,
            Some("deploy") => Some(ContractStorageOperation::Deploy),
            Some("update") => Some(ContractStorageOperation::Update),
            Some(_) => return Err(sys::errf!("invalid operation")),
        };
        reader.read_canonical(|head, state| {
            let height = head.tip().height + 1;
            let pricing = Pricing::read(head.params(), state, height)?;
            Ok(Output::Json(pricing.quote(height, bytes, operation)?))
        })
    });
}
