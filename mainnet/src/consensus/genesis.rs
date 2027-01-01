use base::corestate::balance_key;
use engine::codes;
use field::{Address, Balance, Encode, Hash};
use sys::{errc, fixed_from_hex, Ret};

use crate::BlockRef;

pub(crate) use crate::params::GENESIS_HASH;
const GENESIS_BODY_HEX: &str = "010000000000005c57b08c0000000000000000000000000000000000000000000000000000000000000000ad557702fc70afaf70a855e7b8a4400159643cb5a7fc8a89ba2bce6f818a9b0100000001098b344500000000000000000c1aaa4e6007cc58cfb932052ac0ec25ca356183f80101686172646572746f646f62657474657200";

pub fn genesis() -> Ret<BlockRef> {
    let bytes = fixed_from_hex::<131>(GENESIS_BODY_HEX.as_bytes())?;
    let genesis = BlockRef::decode_exact(
        &bytes,
        crate::block_hash,
        crate::params::address_policy().context(),
    )?;
    if genesis.hash() != Hash::from(GENESIS_HASH) {
        return Err(errc(
            codes::GENESIS_INVALID,
            "mainnet genesis hash mismatch",
        ));
    }

    let mut encoded = genesis.block().header.encode_intro().to_vec();
    for tx in &genesis.block().txs {
        tx.tx().encode_to(&mut encoded);
    }
    if encoded != bytes {
        return Err(errc(
            codes::GENESIS_INVALID,
            "mainnet genesis body mismatch",
        ));
    }
    Ok(genesis)
}

pub fn genesis_state_rows(diamond_form: bool) -> Ret<Vec<(Vec<u8>, Vec<u8>)>> {
    let balances = crate::supply::genesis_balances();
    let mut rows = Vec::with_capacity(balances.len() + 1);
    for (readable, amount) in balances {
        let addr = Address::from_readable(readable, crate::params::address_policy().context())?;
        rows.push((
            balance_key(&addr).to_vec(),
            Balance::hac(amount).checked()?.encode(),
        ));
    }
    rows.push((
        base::corestate::DIAMOND_FORM_KEY.to_vec(),
        vec![u8::from(diamond_form)],
    ));
    Ok(rows)
}
