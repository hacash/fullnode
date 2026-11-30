use base::{StateLayer, StateRead, numeric_state_key, numeric_state_prefix};
use field::*;
use field::{Address, Hash, Uint4};

use crate::contract::{ContractEdition, ContractSto};
use crate::rt::{GasExtra, ItrErr, ItrErrCode::*, MapItrStrErr, SpaceCap, VmrtErr, VmrtRes};
use crate::space::{VolatileKvLimits, validate_scalar_payload_len};
use crate::state::patch::apply_patch_checked;
use crate::state::status::{StatusMap, StatusSto};
use crate::state::storage::{
    ValueSto, clamp_credit_to_cap, credit_cap_for_blocks, parse_period, period_credit,
    refund_for_live_credit, u64_to_i64_sat,
};
use crate::value::{ContractAddress, Value, ValueKey};

const KEY_CONTRACT: u8 = numeric_state_prefix(0xc9);
const KEY_CONTRACT_EDITION: u8 = numeric_state_prefix(0xca);
const KEY_CONTRACT_KV: u8 = numeric_state_prefix(0xcd);
const KEY_CONTRACT_STATUS: u8 = numeric_state_prefix(0xce);

/// Whether a raw state key names the contract object or its edition — the
/// two namespaces a contract CALL must read before executing anything.
///
/// Hosts that serve a VM without a chain state view (the fitsh test
/// orchestration host) use this to turn the generic backend read failure of
/// a direct contract call into a directed message: such a read can only mean
/// the caller reached for a contract outside the chain side, which is
/// reachable only through a `main.<fn>()` submit (GP-T456 T6). Every other
/// key keeps the plain backend error text.
pub fn is_contract_state_key(key: &[u8]) -> bool {
    matches!(
        key.first(),
        Some(&KEY_CONTRACT) | Some(&KEY_CONTRACT_EDITION)
    )
}

/// Disk tag for `addr||key` stored verbatim (`concat.len() <= 32`).
const SKEY_TAG_PLAIN: u8 = 0x00;
/// Disk tag for `sha3(addr||key)` (`concat.len() > 32`).
const SKEY_TAG_HASHED: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageDebug {
    pub value: Value,
    pub live_blocks: u64,
    pub recover_blocks: u64,
    pub active: bool,
    pub recoverable: bool,
}

/// Read-only classification of one persistent contract KV slot, decided
/// exactly the way the contract-side read (`VMState::sload`) decides:
/// settle the rent at the read height, then classify by the remaining
/// credits. Produced by [`VMStateRead::contract_kv_verdict`]; pure read —
/// no gas accounting, no state write-back (the rent decay stays lazy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractKvVerdict {
    /// `sload`'s `Value::Nil` face: no slot on disk, or the rent settled to
    /// zero (live and recover credits both burnt).
    Nil,
    /// `sload`'s value face: live credit remains.
    Active(Value),
    /// `sload`'s directed fault face: live credit burnt, recover credit
    /// remains — a contract read faults `StorageNotActive` here.
    Recoverable(Value),
}

impl ContractKvVerdict {
    /// The exact [`VMState::sload`] outcome for this slot: `Nil` →
    /// `Value::Nil`, `Active` → the value, `Recoverable` → the directed
    /// `StorageNotActive` fault.
    pub fn into_sload_result(self) -> VmrtRes<Value> {
        match self {
            Self::Nil => Ok(Value::Nil),
            Self::Active(v) => Ok(v),
            Self::Recoverable(_) => itr_err_code!(StorageNotActive),
        }
    }

    /// The stored value when a slot carries one (`Active` / `Recoverable`);
    /// `None` on the `Nil` face.
    pub fn into_value(self) -> Option<Value> {
        match self {
            Self::Nil => None,
            Self::Active(v) | Self::Recoverable(v) => Some(v),
        }
    }
}

pub struct VMStateRead<'a> {
    sta: &'a dyn StateRead,
}

pub struct VMState<'a> {
    sta: &'a mut dyn StateLayer,
}

impl<'a> VMStateRead<'a> {
    pub fn wrap(sta: &'a dyn StateRead) -> Self {
        Self { sta }
    }

    pub fn contract(&self, key: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        state_read_get(self.sta, KEY_CONTRACT, key)
    }

    pub fn contract_edition(&self, key: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        state_read_get(self.sta, KEY_CONTRACT_EDITION, key)
    }

    pub fn ctrtkvdb(&self, key: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        state_read_get(self.sta, KEY_CONTRACT_KV, key)
    }

    pub fn ctrtstatus(&self, key: &ContractAddress) -> VmrtRes<Option<StatusSto>> {
        state_read_get(self.sta, KEY_CONTRACT_STATUS, key)
    }

    pub fn debug_storage_get(
        &self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Option<StorageDebug>> {
        let sk = VMState::skey(cadr, k, cap.kv_key_size)?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(None);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            return Ok(None);
        }
        let live = v.live_rest_blocks(gst)?;
        let recover = v.recover_rest_blocks(gst)?;
        Ok(Some(StorageDebug {
            value: v.data.clone(),
            live_blocks: live,
            recover_blocks: recover,
            active: v.is_active(),
            recoverable: v.is_recoverable(),
        }))
    }

    /// Read-only contract KV verdict — the minimal public face over the
    /// persistent storage layout: the same slot-key derivation and the same
    /// settle-then-classify decision as [`VMState::sload`], without gas
    /// accounting and without write-back (the rent decay stays lazy, the
    /// raw slot bytes are never touched). `value_base_size` is the host's
    /// `GasExtra::storege_value_base_size` — the second half of the rent
    /// unit (the value's own byte size is the first half); pass the same
    /// number the executing chain configures so classifications match the
    /// contract-side reads exactly.
    ///
    /// Chain tooling (the fitshc test chain's `test.storage` hook and its
    /// raw KV injection) reads through this instead of replicating the
    /// `ValueSto` byte layout and the settle arithmetic.
    pub fn contract_kv_verdict(
        &self,
        value_base_size: u64,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<ContractKvVerdict> {
        let sk = VMState::skey(cadr, k, cap.kv_key_size)?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(ContractKvVerdict::Nil);
        };
        let unit = (v.data.can_get_size()? as u64).saturating_add(value_base_size);
        v.settle_with_unit(curhei, unit)?;
        if v.is_absent() {
            Ok(ContractKvVerdict::Nil)
        } else if v.is_recoverable() {
            Ok(ContractKvVerdict::Recoverable(v.data))
        } else {
            Ok(ContractKvVerdict::Active(v.data))
        }
    }

    pub fn debug_status_get(&self, cap: &SpaceCap, cadr: &Address, k: &Value) -> VmrtRes<Value> {
        let caddr = VMState::status_contract_addr(cadr)?;
        let status = match self.ctrtstatus(&caddr)? {
            Some(sto) => {
                let status = sto.to_status_map()?;
                status.validate_key_lengths(VMState::status_key_max(cap), StorageError)?;
                status
            }
            None => StatusMap::default(),
        };
        let key = VMState::status_key_bytes(cap, k)?;
        Ok(status.get(&key))
    }
}

impl<'a> VMState<'a> {
    pub fn wrap(sta: &'a mut dyn StateLayer) -> Self {
        Self { sta }
    }

    pub fn contract(&self, key: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        state_get(self.sta, KEY_CONTRACT, key)
    }

    pub fn contract_set(&mut self, key: &ContractAddress, v: &ContractSto) {
        state_set(self.sta, KEY_CONTRACT, key, v);
    }

    pub fn contract_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT, key);
    }

    pub fn contract_edition(&self, key: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        state_get(self.sta, KEY_CONTRACT_EDITION, key)
    }

    pub fn contract_edition_set(&mut self, key: &ContractAddress, v: &ContractEdition) {
        state_set(self.sta, KEY_CONTRACT_EDITION, key, v);
    }

    pub fn contract_edition_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_EDITION, key);
    }

    pub fn ctrtkvdb(&self, key: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        state_get(self.sta, KEY_CONTRACT_KV, key)
    }

    pub fn ctrtkvdb_set(&mut self, key: &ValueKey, v: &ValueSto) {
        state_set(self.sta, KEY_CONTRACT_KV, key, v);
    }

    pub fn ctrtkvdb_del(&mut self, key: &ValueKey) {
        state_del(self.sta, KEY_CONTRACT_KV, key);
    }

    pub fn ctrtstatus(&self, key: &ContractAddress) -> VmrtRes<Option<StatusSto>> {
        state_get(self.sta, KEY_CONTRACT_STATUS, key)
    }

    pub fn ctrtstatus_set(&mut self, key: &ContractAddress, v: &StatusSto) {
        state_set(self.sta, KEY_CONTRACT_STATUS, key, v);
    }

    pub fn ctrtstatus_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_STATUS, key);
    }

    pub fn contract_set_sync_edition(&mut self, addr: &ContractAddress, sto: &ContractSto) {
        self.contract_set(addr, sto);
        self.contract_edition_set(addr, &sto.calc_edition());
    }

    fn status_key_max(cap: &SpaceCap) -> usize {
        VolatileKvLimits::from_space_cap(cap).key_max_bytes
    }

    fn status_contract_addr(cadr: &Address) -> VmrtRes<ContractAddress> {
        ContractAddress::from_addr(*cadr).map_ires(
            StorageError,
            format!(
                "status storage must be in contract address but got {}",
                cadr.to_readable()
            ),
        )
    }

    fn status_key_bytes(cap: &SpaceCap, key: &Value) -> VmrtRes<Vec<u8>> {
        let key = key.extract_key_bytes_with_error_code(StorageKeyInvalid)?;
        let key_max = Self::status_key_max(cap);
        if key.len() > key_max {
            return itr_err_fmt!(
                StorageKeyInvalid,
                "status key too long, max {} bytes but got {}",
                key_max,
                key.len()
            );
        }
        Ok(key)
    }

    fn status_load_by_contract(
        &self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
    ) -> VmrtRes<StatusMap> {
        match self.ctrtstatus(caddr)? {
            Some(sto) => {
                let status = sto.to_status_map()?;
                status.validate_key_lengths(Self::status_key_max(cap), StorageError)?;
                Ok(status)
            }
            None => Ok(StatusMap::default()),
        }
    }

    fn status_load(&self, cap: &SpaceCap, cadr: &Address) -> VmrtRes<StatusMap> {
        let caddr = Self::status_contract_addr(cadr)?;
        self.status_load_by_contract(cap, &caddr)
    }

    fn status_save_by_contract(
        &mut self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
        status: &StatusMap,
    ) -> VmrtRes<()> {
        if status.is_empty() {
            self.ctrtstatus_del(caddr);
            return Ok(());
        }
        status.ensure_save_bounds(cap)?;
        let sto = StatusSto::from_status_map(status)
            .map_ires(StorageError, "serialize status object failed".to_owned())?;
        self.ctrtstatus_set(caddr, &sto);
        Ok(())
    }

    pub(crate) fn status_get_gas(gst: &GasExtra, value: &Value) -> i64 {
        if matches!(value, Value::Nil) {
            0
        } else {
            gst.status_read(value.val_size())
        }
    }

    pub(crate) fn status_put_prepare(
        cap: &SpaceCap,
        key: &Value,
        value: &Value,
    ) -> VmrtRes<(Vec<u8>, usize)> {
        let kbytes = Self::status_key_bytes(cap, key)?;
        let vlen = if matches!(value, Value::Nil) {
            0usize
        } else {
            value.check_scalar()?;
            let vlen = value.extract_bytes_len_with_error_code(StorageValSizeErr)?;
            if !SpaceCap::scalar_field_len_fits(vlen, cap.value_size) {
                let eff_max = cap.value_size.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
                return itr_err_fmt!(
                    StorageValSizeErr,
                    "value too long, max {} bytes but got {}",
                    eff_max,
                    vlen
                );
            }
            vlen
        };
        Ok((kbytes, vlen))
    }

    pub(crate) fn status_put_gas(
        gst: &GasExtra,
        cap: &SpaceCap,
        key: &Value,
        value: &Value,
    ) -> VmrtRes<i64> {
        let (kbytes, vlen) = Self::status_put_prepare(cap, key, value)?;
        Ok(gst.status_write(kbytes.len(), vlen))
    }

    pub(crate) fn sget(&self, cap: &SpaceCap, cadr: &Address, k: &Value) -> VmrtRes<Value> {
        let key = Self::status_key_bytes(cap, k)?;
        Ok(self.status_load(cap, cadr)?.get(&key))
    }

    pub(crate) fn sput(&mut self, cap: &SpaceCap, cadr: &Address, k: Value, v: Value) -> VmrtErr {
        let caddr = Self::status_contract_addr(cadr)?;
        let (key, _vlen) = Self::status_put_prepare(cap, &k, &v)?;
        let mut status = self.status_load_by_contract(cap, &caddr)?;
        status.set_or_remove(key, v)?;
        self.status_save_by_contract(cap, &caddr, &status)
    }

    fn skey(cadr: &Address, key: &Value, key_max: usize) -> VmrtRes<ValueKey> {
        if !cadr.is_supported() {
            return itr_err_fmt!(
                StorageError,
                "storage must be in effective address but got {}",
                cadr.to_readable()
            );
        }
        let k = key.extract_key_bytes_with_error_code(StorageKeyInvalid)?;
        if k.len() > key_max {
            return itr_err_fmt!(
                StorageKeyInvalid,
                "storage key too long, max {} bytes but got {}",
                key_max,
                k.len()
            );
        }
        Ok(ValueKey::from(encode_ctrt_kv_slot(cadr.as_ref(), &k)))
    }

    fn sfetch(&mut self, curhei: u64, gst: &GasExtra, sk: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        let Some(mut v) = self.ctrtkvdb(sk)? else {
            return Ok(None);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(sk);
            return Ok(None);
        }
        self.ctrtkvdb_set(sk, &v);
        Ok(Some(v))
    }

    pub(crate) fn sstat(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(cadr, k, cap.kv_key_size)?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        let live = v.live_rest_blocks(gst)?;
        let recover = v.recover_rest_blocks(gst)?;
        Value::pack_tuple([Value::U64(live), Value::U64(recover)])
    }

    pub(crate) fn sload(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(cadr, k, cap.kv_key_size)?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        if v.is_recoverable() {
            return itr_err_code!(StorageNotActive);
        }
        Ok(v.data)
    }

    // P1 exception (clippy::too_many_arguments): state settlement path (consensus-facing); keeps call sites unchanged
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn snew(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        v.check_non_nil_scalar(StorageNilNotAllowed)?;
        validate_scalar_payload_len(&v, cap.value_size, StorageValSizeErr)?;
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        if self.sfetch(curhei, gst, &sk)?.is_some() {
            return itr_err_code!(StorageKeyExists);
        }
        let unit = ValueSto::unit_for(gst, &v)?;
        let live_credit = period_credit(unit, period, cap.storage_period)?;
        let vobj = ValueSto::new(curhei, v, live_credit, 0)?;
        self.ctrtkvdb_set(&sk, &vobj);
        let gas = gst
            .storage_key_cost
            .saturating_add(u64_to_i64_sat(unit).saturating_mul(period as i64));
        Ok(gas)
    }

    fn commit_edit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        sk: &ValueKey,
        mut old: ValueSto,
    ) -> VmrtRes<(i64, i64)> {
        old.charge = field::BlockHeight::from(curhei);
        let unit = ValueSto::unit_for(gst, &old.data)?;
        let live_cap = credit_cap_for_blocks(
            unit,
            cap.storage_live_max_blocks(),
            "live credit cap overflow",
        )?;
        let recover_cap = credit_cap_for_blocks(
            unit,
            cap.storage_recv_max_blocks(),
            "recover credit cap overflow",
        )?;
        let (live_credit, trimmed_live) =
            clamp_credit_to_cap(old.live_credit.uint() as u64, live_cap);
        let (recover_credit, _) =
            clamp_credit_to_cap(old.recover_credit.uint() as u64, recover_cap);
        old.live_credit = Uint4::from(ValueSto::credit_u32(
            live_credit,
            "edit live credit overflow",
        )?);
        old.recover_credit = Uint4::from(ValueSto::credit_u32(
            recover_credit,
            "edit recover credit overflow",
        )?);
        self.ctrtkvdb_set(sk, &old);
        let fee = u64_to_i64_sat(unit).saturating_mul(gst.storage_edit_mul);
        let rebate = refund_for_live_credit(trimmed_live, cap.storage_period);
        Ok((fee, rebate))
    }

    pub(crate) fn sedit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
    ) -> VmrtRes<(i64, i64)> {
        v.check_non_nil_scalar(StorageNilNotAllowed)?;
        validate_scalar_payload_len(&v, cap.value_size, StorageValSizeErr)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(StorageNotActive);
        }
        old.data = v;
        self.commit_edit(gst, cap, curhei, &sk, old)
    }

    // P1 exception (clippy::too_many_arguments): state settlement path (consensus-facing); keeps call sites unchanged
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spatch(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        expected: Value,
        patch_set: Value,
    ) -> VmrtRes<(Value, i64, i64, usize)> {
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(StorageNotActive);
        }
        let Value::Bytes(old_b) = &old.data else {
            return itr_err_code!(StoragePatchInvalid);
        };
        let (final_bytes, digest) = apply_patch_checked(old_b, &expected, &patch_set, cap)?;
        let digest = Value::Bytes(digest);
        let final_len = final_bytes.len();
        old.data = Value::Bytes(final_bytes);
        let (fee, rebate) = self.commit_edit(gst, cap, curhei, &sk, old)?;
        Ok((digest, fee, rebate, final_len))
    }

    pub(crate) fn srent(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(StorageError, "rent blocks overflow"))?;
        let cur_blocks = crate::state::storage::rest_blocks(v.live_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(StorageError, "rent overflow"))?;
        if next_blocks > cap.storage_live_max_blocks() {
            return itr_err_fmt!(
                StoragePeriodErr,
                "live block budget exceeded, max {} blocks",
                cap.storage_live_max_blocks()
            );
        }
        let next_credit = (v.live_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(StorageError, "rent credit overflow"))?;
        v.live_credit = Uint4::from(ValueSto::credit_u32(next_credit, "rent credit overflow")?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit).saturating_mul(period as i64))
    }

    pub(crate) fn srecv(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_recv_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(StorageError, "recover blocks overflow"))?;
        let cur_blocks = crate::state::storage::rest_blocks(v.recover_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(StorageError, "recover overflow"))?;
        if next_blocks > cap.storage_recv_max_blocks() {
            return itr_err_fmt!(
                StoragePeriodErr,
                "recover block budget exceeded, max {} blocks",
                cap.storage_recv_max_blocks()
            );
        }
        let next_credit = (v.recover_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(StorageError, "recover credit overflow"))?;
        v.recover_credit = Uint4::from(ValueSto::credit_u32(
            next_credit,
            "recover credit overflow",
        )?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit)
            .saturating_mul(period as i64)
            .saturating_div(3))
    }

    pub(crate) fn sdel(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
    ) -> VmrtRes<i64> {
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(0);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(&sk);
            return Ok(0);
        }
        let refund = refund_for_live_credit(v.live_credit.uint() as u64, cap.storage_period);
        self.ctrtkvdb_del(&sk);
        let refund = refund
            .checked_add(gst.storage_key_cost)
            .ok_or_else(|| ItrErr::new(StorageError, "delete refund overflow"))?;
        Ok(refund)
    }
}

/// `0xCD` inner key: tag plaintext and hashed forms so an 11-byte user key
/// (`addr||key` is 32 bytes) cannot occupy the same disk width as `sha3(addr||long)`.
fn encode_ctrt_kv_slot(cadr: &[u8], key: &[u8]) -> Vec<u8> {
    let concat_len = cadr.len().saturating_add(key.len());
    if concat_len > Hash::SIZE {
        let mut stuff = Vec::with_capacity(concat_len);
        stuff.extend_from_slice(cadr);
        stuff.extend_from_slice(key);
        let mut out = Vec::with_capacity(1 + Hash::SIZE);
        out.push(SKEY_TAG_HASHED);
        out.extend_from_slice(&sys::calculate_hash(&stuff));
        out
    } else {
        let mut out = Vec::with_capacity(1 + concat_len);
        out.push(SKEY_TAG_PLAIN);
        out.extend_from_slice(cadr);
        out.extend_from_slice(key);
        out
    }
}

fn state_key<K: Encode>(idx: u8, key: &K) -> Vec<u8> {
    numeric_state_key(idx, key)
}

fn state_get<K: Encode, V: Decode + Default>(
    sta: &dyn StateLayer,
    idx: u8,
    key: &K,
) -> VmrtRes<Option<V>> {
    let k = state_key(idx, key);
    let bytes = sta
        .get(&k)
        .map_err(|e| ItrErr::new(StateReadFailed, &e.to_string()))?;
    match bytes {
        Some(b) => match V::decode(b.as_ref()) {
            Ok((v, _)) => Ok(Some(v)),
            Err(e) => Err(ItrErr::new(StateDecodeFailed, &e.to_string())),
        },
        None => Ok(None),
    }
}

fn state_read_get<K: Encode, V: Decode + Default>(
    sta: &dyn StateRead,
    idx: u8,
    key: &K,
) -> VmrtRes<Option<V>> {
    let k = state_key(idx, key);
    let bytes = sta
        .get(&k)
        .map_err(|e| ItrErr::new(StateReadFailed, &e.to_string()))?;
    match bytes {
        Some(b) => match V::decode(b.as_ref()) {
            Ok((v, _)) => Ok(Some(v)),
            Err(e) => Err(ItrErr::new(StateDecodeFailed, &e.to_string())),
        },
        None => Ok(None),
    }
}

fn state_set<K: Encode, V: Encode>(sta: &mut dyn StateLayer, idx: u8, key: &K, v: &V) {
    let k = state_key(idx, key);
    sta.set(&k, v.encode());
}

fn state_del<K: Encode>(sta: &mut dyn StateLayer, idx: u8, key: &K) {
    let k = state_key(idx, key);
    sta.del(&k);
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independent of `apply_patch_checked`, so the spatch digest assertions below
    // verify the helper rather than restate it.
    use sha2::{Digest, Sha256};

    /// A `StateLayer` whose reads fail, standing in for a canonical backend
    /// read error at the VM state boundary.
    struct FailingLayer;
    impl base::StateRead for FailingLayer {
        fn get(&self, _key: &[u8]) -> sys::Ret<Option<Vec<u8>>> {
            sys::errf!("injected backend read failure")
        }
    }
    impl StateLayer for FailingLayer {
        fn set(&mut self, _key: &[u8], _val: Vec<u8>) {}
        fn del(&mut self, _key: &[u8]) {}
    }

    /// In-memory layer storing bytes under a key.
    struct CorruptLayer(std::collections::HashMap<Vec<u8>, Vec<u8>>);
    impl base::StateRead for CorruptLayer {
        fn get(&self, key: &[u8]) -> sys::Ret<Option<Vec<u8>>> {
            Ok(self.0.get(key).cloned())
        }
    }
    impl StateLayer for CorruptLayer {
        fn set(&mut self, key: &[u8], val: Vec<u8>) {
            self.0.insert(key.to_vec(), val);
        }
        fn del(&mut self, key: &[u8]) {
            self.0.remove(key);
        }
    }

    #[test]
    fn backend_read_failure_is_state_read_failed() {
        let sta = FailingLayer;
        let err = state_get::<field::Address, field::Uint8>(
            &sta,
            KEY_CONTRACT,
            &field::Address::default(),
        )
        .unwrap_err();
        assert_eq!(err.0, crate::rt::ItrErrCode::StateReadFailed);
    }

    /// GP-T456 T6: the contract object / edition namespaces are exactly what
    /// a contract CALL must read first — the classifier that lets a
    /// chain-view-less host give the directed "call through main.<fn>()"
    /// message must accept those two keys and nothing else.
    #[test]
    fn contract_state_key_classifier_scopes_the_two_contract_namespaces() {
        let contract_key = state_key(KEY_CONTRACT, &field::Address::default());
        let edition_key = state_key(KEY_CONTRACT_EDITION, &field::Address::default());
        assert!(is_contract_state_key(&contract_key), "contract object key");
        assert!(is_contract_state_key(&edition_key), "contract edition key");
        // User contract storage (0xcd), status (0xce), and an empty key are
        // NOT contract-call reads: they keep the plain backend error text.
        let storage_key = state_key(KEY_CONTRACT_KV, &ValueKey::from(vec![0x01]));
        assert!(!is_contract_state_key(&storage_key), "user storage key");
        assert!(!is_contract_state_key(&[]), "empty key");
        assert!(!is_contract_state_key(&[0x00]), "zero prefix");
        let _ = KEY_CONTRACT_STATUS; // 0xce is out of scope by the same law
    }

    #[test]
    fn corrupt_storage_bytes_is_state_decode_failed() {
        let mut map = CorruptLayer(Default::default());
        let k = ValueKey::from(vec![0x01, 0x02, 0x03]);
        let sk = state_key(KEY_CONTRACT_KV, &k);
        map.set(&sk, vec![0xde, 0xad, 0xbe, 0xef]);
        let err = state_get::<_, ValueSto>(&map, KEY_CONTRACT_KV, &k).unwrap_err();
        assert_eq!(err.0, crate::rt::ItrErrCode::StateDecodeFailed);
    }

    #[test]
    fn missing_key_is_ok_none() {
        let map = CorruptLayer(Default::default());
        let k = ValueKey::from(vec![0x04, 0x05, 0x06]);
        assert!(
            state_get::<_, ValueSto>(&map, KEY_CONTRACT_KV, &k)
                .unwrap()
                .is_none()
        );
    }

    fn contract_addr() -> Address {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = 0x42;
        Address::from(raw)
    }

    #[test]
    fn ctrt_kv_slot_tags_plain_and_hashed() {
        let addr = contract_addr();
        let short = vec![0xab; 11];
        let long = vec![0xab; 12];
        let plain = encode_ctrt_kv_slot(addr.as_ref(), &short);
        let hashed = encode_ctrt_kv_slot(addr.as_ref(), &long);

        assert_eq!(plain[0], SKEY_TAG_PLAIN);
        assert_eq!(&plain[1..], [addr.as_ref(), short.as_slice()].concat());
        assert_eq!(plain.len(), 1 + Address::SIZE + 11);

        assert_eq!(hashed[0], SKEY_TAG_HASHED);
        let expect_hash = sys::calculate_hash([addr.as_ref(), long.as_slice()].concat());
        assert_eq!(&hashed[1..], expect_hash.as_slice());
        assert_eq!(hashed.len(), 1 + Hash::SIZE);
        assert_ne!(plain[0], hashed[0]);
    }

    /// The public read-only verdict decides exactly like `sload`: missing
    /// slot / fully burnt rent → Nil, live → the value, recoverable → the
    /// directed `StorageNotActive` fault through `into_sload_result`. The
    /// slot is laid down through the real `ValueSto` encoding, and the read
    /// never rewrites the raw bytes (the decay stays lazy).
    #[test]
    fn contract_kv_verdict_matches_the_sload_decision() {
        let addr = contract_addr();
        let cap = SpaceCap::new(1000);
        // GasExtra::new's `storege_value_base_size` — the host-configured
        // second half of the rent unit (U64(7) is 8 bytes → unit 28).
        let base = 20u64;
        let unit = (Value::U64(7).can_get_size().unwrap() as u64) + base;
        assert_eq!(unit, 28);
        let key = Value::Bytes(vec![0x01]);

        let mut layer = CorruptLayer(Default::default());
        let raw_slot = |lay: &CorruptLayer| {
            let sk = VMState::skey(&addr, &key, cap.kv_key_size).unwrap();
            lay.0
                .get(&state_key(KEY_CONTRACT_KV, &sk))
                .cloned()
                .expect("slot present")
        };
        let verdict = |lay: &CorruptLayer, hei: u64| {
            VMStateRead::wrap(lay)
                .contract_kv_verdict(base, &cap, hei, &addr, &key)
                .unwrap()
        };

        // Missing slot → Nil, the sload Nil face.
        assert_eq!(verdict(&layer, 1000), ContractKvVerdict::Nil);
        assert_eq!(
            verdict(&layer, 1000).into_sload_result().unwrap(),
            Value::Nil
        );

        // Live slot (charged at 1000, 50 blocks of credit) → Active.
        let mut sto = ValueSto::new(1000, Value::U64(7), unit * 50, 0).unwrap();
        VMState::wrap(&mut layer)
            .ctrtkvdb_set(&VMState::skey(&addr, &key, cap.kv_key_size).unwrap(), &sto);
        let before = raw_slot(&layer);
        assert_eq!(
            verdict(&layer, 1049),
            ContractKvVerdict::Active(Value::U64(7))
        );
        assert_eq!(
            verdict(&layer, 1049).into_sload_result().unwrap(),
            Value::U64(7)
        );

        // Rent burnt out exactly at the credit end → the Nil face; the raw
        // bytes are untouched by either read (lazy decay, no write-back).
        assert_eq!(verdict(&layer, 1050), ContractKvVerdict::Nil);
        assert_eq!(
            verdict(&layer, 1050).into_sload_result().unwrap(),
            Value::Nil
        );
        assert_eq!(raw_slot(&layer), before);

        // Recoverable slot (live burnt, recover credit left): the verdict
        // names it and `into_sload_result` raises the directed fault a
        // contract read would raise.
        sto = ValueSto::new(1000, Value::U64(7), 0, unit * 50).unwrap();
        VMState::wrap(&mut layer)
            .ctrtkvdb_set(&VMState::skey(&addr, &key, cap.kv_key_size).unwrap(), &sto);
        assert_eq!(
            verdict(&layer, 1000),
            ContractKvVerdict::Recoverable(Value::U64(7))
        );
        let err = verdict(&layer, 1000).into_sload_result().unwrap_err();
        assert_eq!(err.0, crate::rt::ItrErrCode::StorageNotActive, "{err}");

        // Fully burnt slot on disk (both credits zero) reads as the Nil face.
        sto = ValueSto::new(1000, Value::U64(7), 0, 0).unwrap();
        VMState::wrap(&mut layer)
            .ctrtkvdb_set(&VMState::skey(&addr, &key, cap.kv_key_size).unwrap(), &sto);
        assert_eq!(verdict(&layer, 1000), ContractKvVerdict::Nil);

        // The key-length face is sload's own (same `skey` derivation).
        let long_key = Value::Bytes(vec![0x01; cap.kv_key_size + 1]);
        let err = VMStateRead::wrap(&layer)
            .contract_kv_verdict(base, &cap, 1000, &addr, &long_key)
            .unwrap_err();
        assert_eq!(err.0, crate::rt::ItrErrCode::StorageKeyInvalid, "{err}");
    }

    #[test]
    fn skey_rejects_oversize_and_keeps_tag() {
        let addr = contract_addr();
        let sk = VMState::skey(&addr, &Value::Bytes(vec![0x01; 11]), 128).unwrap();
        assert_eq!(sk.encode()[0], SKEY_TAG_PLAIN);
        let sk = VMState::skey(&addr, &Value::Bytes(vec![0x01; 12]), 128).unwrap();
        assert_eq!(sk.encode()[0], SKEY_TAG_HASHED);
        let err = VMState::skey(&addr, &Value::Bytes(vec![0x01; 129]), 128).unwrap_err();
        assert_eq!(err.0, StorageKeyInvalid);
    }

    fn gst() -> GasExtra {
        GasExtra::new(0, &base::VmExecutionParams::default())
    }

    fn cap() -> SpaceCap {
        SpaceCap::new(0)
    }

    #[test]
    fn spatch_expected_mismatch_does_not_write() {
        let mut map = CorruptLayer(Default::default());
        let mut sta = VMState::wrap(&mut map);
        let gst = gst();
        let cap = cap();
        let addr = contract_addr();
        let key = Value::Bytes(b"k".to_vec());
        let original = Value::Bytes(b"hello".to_vec());
        sta.snew(
            &gst,
            &cap,
            1,
            &addr,
            key.clone(),
            original.clone(),
            Value::U8(10),
        )
        .unwrap();
        let patch = crate::state::patch::encode_patch_set(&[(0, 1, b"H")]).unwrap();
        let err = sta
            .spatch(
                &gst,
                &cap,
                1,
                &addr,
                key.clone(),
                Value::Bytes(b"HELLO".to_vec()),
                Value::Bytes(patch),
            )
            .unwrap_err();
        assert_eq!(err.0, StoragePatchExpected);
        let loaded = sta.sload(&gst, &cap, 1, &addr, &key).unwrap();
        assert_eq!(loaded, original);
    }

    #[test]
    fn spatch_rejects_non_bytes_and_matches_sedit_fee() {
        let mut map = CorruptLayer(Default::default());
        let mut sta = VMState::wrap(&mut map);
        let gst = gst();
        let cap = cap();
        let addr = contract_addr();
        let key_u = Value::Bytes(b"u".to_vec());
        sta.snew(
            &gst,
            &cap,
            1,
            &addr,
            key_u.clone(),
            Value::U64(7),
            Value::U8(10),
        )
        .unwrap();
        let patch = crate::state::patch::encode_patch_set(&[(0, 1, b"H")]).unwrap();
        let err = sta
            .spatch(
                &gst,
                &cap,
                1,
                &addr,
                key_u,
                Value::Bytes(b"hello".to_vec()),
                Value::Bytes(patch.clone()),
            )
            .unwrap_err();
        assert_eq!(err.0, StoragePatchInvalid);

        let key_a = Value::Bytes(b"a".to_vec());
        let key_b = Value::Bytes(b"b".to_vec());
        let original = Value::Bytes(b"hello".to_vec());
        sta.snew(
            &gst,
            &cap,
            1,
            &addr,
            key_a.clone(),
            original.clone(),
            Value::U8(10),
        )
        .unwrap();
        sta.snew(
            &gst,
            &cap,
            1,
            &addr,
            key_b.clone(),
            original.clone(),
            Value::U8(10),
        )
        .unwrap();
        let (digest, fee, rebate, final_len) = sta
            .spatch(
                &gst,
                &cap,
                1,
                &addr,
                key_a.clone(),
                original.clone(),
                Value::Bytes(patch),
            )
            .unwrap();
        let final_bytes = b"Hello".to_vec();
        assert_eq!(final_len, final_bytes.len());
        assert_eq!(digest, Value::Bytes(Sha256::digest(&final_bytes).to_vec()));
        let (fee2, rebate2) = sta
            .sedit(
                &gst,
                &cap,
                1,
                &addr,
                key_b,
                Value::Bytes(final_bytes.clone()),
            )
            .unwrap();
        assert_eq!((fee, rebate), (fee2, rebate2));
        assert_eq!(
            sta.sload(&gst, &cap, 1, &addr, &key_a).unwrap(),
            Value::Bytes(final_bytes)
        );
    }
}
