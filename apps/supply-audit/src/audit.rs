//! Reconcile state balances and channel holdings with the issued supply.

use base::corestate::{
    base_total_key, latest_diamond_key, BaseTotal, KEY_BALANCE, TEXT_KEY_PREFIX,
};
use field::{Address, Amount, Balance, ChannelId, ChannelSto, Decode, UNIT_238, UNIT_MEI};
use mainnet::supply;
use num_bigint::{BigInt, Sign};
use protocol::mainnet::state::{MintStateRead, MintTotal, KEY_CHANNEL};
use std::cmp::Reverse;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
};
use sys::{errf, Ret, ToHex};

// Keep the entire native mantissa. Quantizing each account to 238 before
// summing would silently discard small amounts.
fn exact(a: &Amount) -> Ret<BigInt> {
    if a.is_negative() {
        return Err(errf!("negative custody amount {}", a.to_fin_string()));
    }
    Ok(BigInt::from_bytes_be(Sign::Plus, a.byte()) * BigInt::from(10u8).pow(a.unit().into()))
}

fn from_238(value: u128) -> BigInt {
    BigInt::from(value) * BigInt::from(10u8).pow(UNIT_238.into())
}

fn hac(value: &BigInt) -> String {
    let digits = format!(
        "{:0>width$}",
        value.magnitude(),
        width = UNIT_MEI as usize + 1
    );
    let (whole, frac) = digits.split_at(digits.len() - UNIT_MEI as usize);
    let frac = frac.trim_end_matches('0');
    let sign = if value.sign() == Sign::Minus { "-" } else { "" };
    if frac.is_empty() {
        format!("{sign}{whole}")
    } else {
        format!("{sign}{whole}.{frac}")
    }
}

fn decode<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(data: &[u8]) -> Ret<T> {
    field::decode_exact(data, mainnet::params::address_policy().context(), |_, _| {
        errf!("trailing bytes decoding {}", std::any::type_name::<T>())
    })
}

pub(super) fn audit(
    state: &db::StoredState<'_>,
    top: usize,
    mut dump: Option<BufWriter<File>>,
) -> Ret<bool> {
    let cp = state.checkpoint();
    state.verify_identity(
        mainnet::params::MAINNET_CHAIN_ID,
        mainnet::params::GENESIS_HASH.into(),
    )?;
    let table = mainnet::params::reward_table();
    let totals = supply::calculate(cp.height(), &table, MintStateRead::wrap(state))?;
    let genesis = supply::genesis_allocation()?;
    let mut balances = BigInt::default();
    let mut channels: [(u64, BigInt); 4] = Default::default();
    let mut locked_238 = 0u128;
    let mut locked_sat = 0u128;
    let mut text_keys = BTreeSet::new();
    let mut has_diamond = false;
    let mut has_mint_total = false;
    let mut export = vec![];
    let mut histogram = BTreeMap::new();
    let mut richest = BTreeSet::new();
    let (mut rows, mut empty, mut fine) = (0u64, 0u64, 0u64);
    state.scan(|key, raw| {
        let (&prefix, id) = key.split_first().ok_or_else(|| errf!("empty state key"))?;
        if prefix == TEXT_KEY_PREFIX {
            text_keys.insert(String::from_utf8_lossy(key).into_owned());
        }
        *histogram.entry(prefix).or_insert(0u64) += 1;
        if key == base_total_key() {
            decode::<BaseTotal>(raw)?;
        }
        if key == MintStateRead::TOTAL_KEY {
            decode::<MintTotal>(raw)?;
            has_mint_total = true;
        }
        has_diamond |= key == latest_diamond_key();
        match prefix {
            KEY_BALANCE => {
                let addr = decode::<Address>(id)?;
                let bal = decode::<Balance>(raw)?;
                let amount = &bal.hacash;
                balances += exact(amount)?;
                rows += 1;
                empty += u64::from(amount.is_zero());
                fine += u64::from(!amount.is_exact_unit(UNIT_238)?);
                if dump.is_some() {
                    export.push((
                        Reverse(bal.hacash.clone()),
                        addr.to_readable(),
                        bal.satoshi.uint(),
                        bal.diamond.uint(),
                        bal.assets.length(),
                    ));
                } else if top > 0 {
                    richest.insert((bal.hacash, Reverse(addr.to_readable())));
                    if richest.len() > top {
                        richest.pop_first();
                    }
                }
            }
            KEY_CHANNEL => {
                decode::<ChannelId>(id)?;
                let ch = decode::<ChannelSto>(raw)?;
                let (count, dep) = channels
                    .get_mut(ch.status.uint() as usize)
                    .ok_or_else(|| errf!("invalid channel status"))?;
                *count += 1;
                if ch.status.uint() <= 1 {
                    let l = &ch.left_bill.balance;
                    let r = &ch.right_bill.balance;
                    locked_238 += u128::from(l.hacash.add_mode_u64(&r.hacash)?.to_238_u64()?);
                    locked_sat += u128::from(l.satoshi.uint()) + u128::from(r.satoshi.uint());
                }
                *dep +=
                    exact(&ch.left_bill.balance.hacash)? + exact(&ch.right_bill.balance.hacash)?;
            }
            _ => {}
        }
        Ok(())
    })?;
    if rows == 0 {
        return Err(errf!("no balance rows in mainnet state"));
    }
    if (has_diamond || channels.iter().any(|(n, _)| *n > 0)) && !has_mint_total {
        return Err(errf!("missing mainnet mint counters"));
    }
    if let Some(out) = dump.as_mut() {
        export.sort_unstable();
        for (index, (Reverse(amount), addr, sat, dia, assets)) in export.into_iter().enumerate() {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                addr,
                amount.to_238_u128()?,
                hac(&exact(&amount)?),
                sat,
                dia,
                assets,
                amount.to_fin_string()
            )
            .map_err(|e| errf!("write dump: {e}"))?;
            if index < top {
                richest.insert((amount, Reverse(addr)));
            }
        }
        out.flush().map_err(|e| errf!("write dump: {e}"))?
    }
    let live = &channels[0].1 + &channels[1].1;
    let available = &balances + &live;
    let expected = from_238(totals.circulation + genesis);
    let difference = &available - &expected;
    let b = totals.base;
    let m = totals.mint;
    println!(
        "stable height {} hash {}",
        cp.height(),
        cp.hash().as_ref().to_hex()
    );
    for (label, value) in [
        ("initial allocation", genesis),
        ("block reward", totals.reward),
        ("channel interest", totals.interest),
        ("burned fees", totals.burned),
        ("  transaction fee burn", b.tx_fee_burn90_238.uint()),
        ("  VM gas", b.ast_vm_gas_burn_238.uint()),
        ("  contract cost", b.contracts.protocol_cost_burn_238.uint()),
        ("  asset issue", m.asset_issue_burn_238.uint()),
        ("  inscription", m.diamond_insc_burn_238.uint()),
        ("blackhole burn", b.blackhole_hac_burn_238.uint()),
        ("circulation", totals.circulation),
        ("recorded channel deposit", m.channel_deposit_238.uint()),
    ] {
        println!("{label}: {} HAC", hac(&from_238(value)))
    }
    println!("balance entries {rows}, zero HAC {empty}, finer than unit 238 {fine}");
    for (status, (count, deposit)) in channels.iter().enumerate() {
        println!(
            "channel status {status}: {count}, {} HAC {}",
            hac(deposit),
            if status > 1 { "(excluded)" } else { "" }
        );
    }
    println!("text keys {text_keys:?}");
    for (key, count) in histogram {
        println!("prefix 0x{key:02x}: {count}");
    }
    for (amount, Reverse(addr)) in richest.into_iter().rev() {
        println!("{} {} HAC", addr, hac(&exact(&amount)?))
    }
    let live_count = channels[0].0 + channels[1].0;
    println!("live channels {live_count} recorded {}, locked SAT {locked_sat} recorded {}, locked HAC (238) {locked_238} recorded {}",m.opening_channel.uint(),m.channel_deposit_sat.uint(),m.channel_deposit_238.uint());
    let counters_ok = live_count == m.opening_channel.uint()
        && locked_sat == u128::from(m.channel_deposit_sat.uint())
        && locked_238 == m.channel_deposit_238.uint();
    let deposit_delta = &live - from_238(m.channel_deposit_238.uint());
    for (label, value) in [
        ("balances", &balances),
        ("live deposits", &live),
        ("deposit delta", &deposit_delta),
        ("held", &available),
        ("expected", &expected),
        ("unexplained", &difference),
    ] {
        println!("{label}: {} HAC", hac(value));
    }
    // The historical audit permits 0.0001 HAC of aggregate rounding.
    let dust = from_238(1_000_000);
    println!("aggregate tolerance {} HAC", hac(&dust));
    let verdict = if !counters_ok {
        "CHANNEL COUNTER MISMATCH"
    } else if difference == BigInt::default() {
        "BALANCED"
    } else if difference.magnitude() <= dust.magnitude() {
        "WITHIN HISTORICAL TOLERANCE"
    } else if difference.sign() == Sign::Minus {
        "HAC MISSING"
    } else {
        "EXCESS HAC"
    };
    println!("RESULT: {verdict}");
    Ok(counters_ok && difference.magnitude() <= dust.magnitude())
}
