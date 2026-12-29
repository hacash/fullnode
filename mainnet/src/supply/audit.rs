//! Reconcile the selected state's accounts and live channel deposits.
//! The caller pins one version for both the initial lookup and the row scan.
use super::{calculate, genesis_allocation, Supply};
use base::corestate::{HacReconciliation, KEY_BALANCE};
use field::{Address, Amount, Balance, ChannelId, ChannelSto, Decode, Hash, UNIT_238};
use protocol::mainnet::state::KEY_CHANNEL;
use sys::{errf, Ret, ToHex};

pub struct Audit {
    height: u64,
    hash: Hash,
    supply: Supply,
    balances: Amount,
    channels: [(u64, Amount); 4],
    locked_sat: u128,
    rows: u64,
    empty: u64,
    fine: u64,
}

pub struct AuditReport {
    pub balanced: bool,
    pub summary: String,
}

fn decode<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(data: &[u8]) -> Ret<T> {
    field::decode_exact(data, crate::params::address_policy().context(), |_, _| {
        errf!("trailing bytes decoding {}", std::any::type_name::<T>())
    })
}

impl Audit {
    pub fn new(height: u64, hash: Hash, state: &dyn base::state::StateRead) -> Ret<Self> {
        Ok(Self {
            height,
            hash,
            supply: calculate(height, &crate::params::reward_table(), state)?,
            balances: Amount::zero(),
            channels: Default::default(),
            locked_sat: 0,
            rows: 0,
            empty: 0,
            fine: 0,
        })
    }

    /// Return decoded accounts for optional offline export. Keep no address list.
    pub fn observe(&mut self, key: &[u8], raw: &[u8]) -> Ret<Option<(Address, Balance)>> {
        let (&prefix, id) = key.split_first().ok_or_else(|| errf!("empty state key"))?;
        match prefix {
            KEY_BALANCE => {
                let addr = decode::<Address>(id)?;
                let bal = decode::<Balance>(raw)?;
                self.balances = self.balances.add_exact(&bal.hacash)?;
                self.rows += 1;
                self.empty += u64::from(bal.hacash.is_zero());
                self.fine += u64::from(!bal.hacash.is_exact_unit(UNIT_238)?);
                return Ok(Some((addr, bal)));
            }
            KEY_CHANNEL => {
                decode::<ChannelId>(id)?;
                let ch = decode::<ChannelSto>(raw)?;
                let (count, dep) = self
                    .channels
                    .get_mut(ch.status.uint() as usize)
                    .ok_or_else(|| errf!("invalid channel status"))?;
                *count += 1;
                let l = &ch.left_bill.balance;
                let r = &ch.right_bill.balance;
                if ch.status.uint() <= 1 {
                    self.locked_sat += u128::from(l.satoshi.uint()) + u128::from(r.satoshi.uint());
                }
                *dep = dep.add_exact(&l.hacash)?.add_exact(&r.hacash)?;
            }
            _ if key == HacReconciliation::KEY => {
                if decode::<HacReconciliation>(raw)? != self.supply.exact {
                    return Err(errf!("reconciliation record changed during scan"));
                }
            }
            _ => {}
        }
        Ok(None)
    }

    pub fn finish(self) -> Ret<AuditReport> {
        if self.rows == 0 {
            return Err(errf!("no balance rows in mainnet state"));
        }
        let initial = Amount::coin_u128(genesis_allocation()?, UNIT_238);
        let reward = Amount::coin_u128(self.supply.reward, UNIT_238);
        let live = self.channels[0].1.add_exact(&self.channels[1].1)?;
        let held = self.balances.add_exact(&live)?;
        let expected = self.supply.circulation.add_exact(&initial)?;
        let (status, sign, difference) = if held < expected {
            ("HAC MISSING", "-", expected.sub_exact(&held)?)
        } else if held > expected {
            ("EXCESS HAC", "", held.sub_exact(&expected)?)
        } else {
            ("BALANCED", "", Amount::zero())
        };
        let flows = self.supply.exact;
        let mut lines = vec![format!(
            "[SupplyAudit] height={} hash={}",
            self.height,
            self.hash.as_ref().to_hex()
        )];
        for (label, value) in [
            ("initial allocation", &initial),
            ("block reward", &reward),
            ("channel interest", &flows.channel_interest),
            ("protocol burn", &flows.protocol_burn),
            ("blackhole burn", &flows.blackhole_burn),
            ("miner precision burn", &flows.miner_precision_burn),
            ("circulation", &self.supply.circulation),
            ("balances", &self.balances),
            ("live deposits", &live),
            ("held", &held),
            ("expected", &expected),
        ] {
            lines.push(format!("  {label}: {} HAC", value.to_unit_string("mei")));
        }
        lines.push(format!(
            "  balance entries {}, zero HAC {}, finer than unit 238 {}",
            self.rows, self.empty, self.fine
        ));
        for (status, (count, dep)) in self.channels.iter().enumerate() {
            lines.push(format!(
                "  channel status {status}: {count}, {} HAC{}",
                dep.to_unit_string("mei"),
                if status > 1 { " (excluded)" } else { "" }
            ));
        }
        lines.push(format!(
            "  live channels {}, locked SAT {}",
            self.channels[0].0 + self.channels[1].0,
            self.locked_sat
        ));
        lines.push(format!(
            "[SupplyAudit] RESULT: {status} difference={sign}{} HAC",
            difference.to_unit_string("mei")
        ));
        Ok(AuditReport {
            balanced: difference.is_zero(),
            summary: lines.join("\n"),
        })
    }
}
