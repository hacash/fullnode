use crate::diamond::{mine_diamond, verify_diamond_hash, verify_diamond_reward};
use base::action::ActOut;
use base::corestate::{total_add_diamond_number, BLACKHOLE_ADDR};
use base::ledger::Ledger;
use base::tx_view::ExecMode;
use base::DIAMOND_STATUS_NORMAL;
use field::{DiamondSmelt, DiamondSto, Encode, Inscripts, Uint2};
use protocol::mainnet::consts::HACD_BURN_AFTER;
use protocol::mainnet::params::DiamondMintRules;
use protocol::mainnet::state::{balance_hacd_add, with_mint_total, MintState};
use sys::Ret;

use protocol::mainnet::hacd::HacdMint;

/// Average bid burn at mint time (old `calculate_diamond_average_bid_burn`):
/// fixed 10 up to the window, then the running burn accumulator over the
/// diamonds minted past the 90%-burn gate, plus one.
fn calculate_diamond_average_bid_burn(
    diamond_number: u32,
    hacd_burn_238: u128,
    rules: &DiamondMintRules,
) -> Ret<Uint2> {
    if diamond_number <= rules.average_bid_burn_after {
        return Ok(Uint2::from(10));
    }
    let bsnum = diamond_number - HACD_BURN_AFTER;
    let avgbid = hacd_burn_238 / 10_000_000_000 / bsnum as u128 + 1;
    if avgbid > u16::MAX as u128 {
        return Err(sys::errf!("average bid burn overflow u16"));
    }
    Ok(Uint2::from(avgbid as u16))
}

/// Life gene (old `calculate_diamond_life_gene`): the medium hash alone,
/// then mixed with the block hash, then also with the encoded bid fee —
/// per the `mint.diamond_rules` windows.
fn calculate_diamond_life_gene(
    dianum: u32,
    diamhash: &[u8; 32],
    pending_block_hash: &field::Hash,
    diabidfee: &field::Amount,
    rules: &DiamondMintRules,
) -> field::Hash {
    let mut vgenehash = *diamhash;
    if dianum > rules.visual_gene_block_hash_after {
        let mut vgenestuff = diamhash.to_vec();
        vgenestuff.extend_from_slice(pending_block_hash.as_ref());
        if dianum > rules.visual_gene_bid_fee_after {
            diabidfee.encode_to(&mut vgenestuff);
        }
        vgenehash = sys::calculate_hash(vgenestuff);
    }
    field::Hash::from(vgenehash)
}

/// Execute a Hacash-compatible diamond mint for a chain using the standard mint state.
pub fn execute_hacd_mint(mint: &HacdMint, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let act = &mint.d;
    let env = ctx.env().clone();
    let rules = ctx.params().get_shared::<DiamondMintRules>()?;
    let diamond_form = protocol::transfer::diamond_form(ctx)?;
    let strict = env.mode != ExecMode::Sync;
    if strict {
        verify_diamond_reward(act.address)?;
        if env.tx.ty != base::types::TX_TYPE_2 {
            return Err(sys::errf!("HacdMint can only be executed in tx type 2"));
        }
    }
    let pending_height = env.height;
    let pending_hash = env.block_hash;
    let tx_bid_fee = env.tx.fee.clone();
    let dianum = act.number.uint();
    let name = act.diamond;
    let prev_hash = act.prev_hash;
    let nonce = act.nonce;
    let address = act.address;
    // The 90%-burn contribution: the legacy extra9 fee discount. A mint tx
    // is TOP_ONLY (the only action in a type-2 tx), so `fee_got` is exactly
    // `fee - 1 unit of the fee's own unit` when the mint is extra9 (old
    // `StdTransaction::fee_got`), and equals `fee` otherwise — both sides
    // are derived deterministically from the action and the tx fee.
    let tx_bid_burn_238 = if dianum > HACD_BURN_AFTER {
        let fee_got = if env.tx.ty != base::types::TX_TYPE_3 && tx_bid_fee.unit() > 1 {
            tx_bid_fee.unit_sub(1)?
        } else {
            tx_bid_fee.clone()
        };
        let burn = tx_bid_fee.sub_mode_u128(&fee_got)?;
        Some(burn.to_238_u64()? as u128)
    } else {
        None
    };

    let mut state = MintState::wrap(ctx.layer());
    if strict {
        // An auction entry can be tried before its mining slot. Actual
        // blocks always obey the height rule, even with a zero block hash.
        if env.mode != ExecMode::Pending && !pending_height.is_multiple_of(5) {
            return Err(sys::errf!(
                "diamond must be in a block height that is divisible by 5"
            ));
        }
        let latest = state.read().latest_diamond()?;
        let latestdianum = latest.as_ref().map(|s| s.number.uint()).unwrap_or(0);
        let neednextnumber = latestdianum + 1;
        if dianum != neednextnumber {
            return Err(sys::errf!(
                "diamond number expected {} but got {}",
                neednextnumber,
                dianum
            ));
        }
        if dianum > 1 && latest.as_ref().map(|s| s.born_hash).unwrap_or_default() != prev_hash {
            return Err(sys::errf!(
                "diamond prev hash expected {:?} but got {:?}",
                latest.as_ref().map(|s| s.born_hash),
                prev_hash
            ));
        }
    }

    let (sha3hx, mediumhx, diahx) = mine_diamond(
        act.number,
        &prev_hash,
        &nonce,
        &address,
        &act.custom_message,
    );
    if strict {
        let dianame = verify_diamond_hash(dianum, &sha3hx, &mediumhx, &diahx)?;
        if name != dianame {
            return Err(sys::errf!(
                "diamond name expected {:?} but got {:?}",
                dianame.to_readable(),
                name.to_readable()
            ));
        }
        if state.read().diamond(&name)?.is_some() {
            return Err(sys::errf!("diamond already exists"));
        }
    }

    let projected_burn =
        state.read().get_hacd_bid_burn_238()?.uint() + tx_bid_burn_238.unwrap_or(0);
    let average_bid_burn = calculate_diamond_average_bid_burn(dianum, projected_burn, &rules)?;
    let life_gene =
        calculate_diamond_life_gene(dianum, &mediumhx, &pending_hash, &tx_bid_fee, &rules);
    let diasmelt = DiamondSmelt {
        diamond: name,
        number: act.number,
        born_height: field::BlockHeight::from(pending_height),
        born_hash: pending_hash,
        prev_hash,
        miner_address: address,
        bid_fee: tx_bid_fee,
        nonce,
        average_bid_burn,
        life_gene,
    };
    state.latest_diamond_set(&diasmelt);
    state.diamond_smelt_set(&name, &diasmelt);
    state.diamond_set(
        &name,
        &DiamondSto {
            status: DIAMOND_STATUS_NORMAL,
            address,
            prev_engraved_height: field::BlockHeight::default(),
            inscripts: Inscripts::default(),
        },
    );
    state.diamond_name_set(act.number, &name);
    if diamond_form {
        let mut owned = state.read().diamond_owned(&address)?.unwrap_or_default();
        owned.push_one(&name)?;
        state.diamond_owned_set(&address, &owned);
    }
    balance_hacd_add(&mut state, &address, &field::DiamondNumber::from(1))?;
    let burn_acc = match tx_bid_burn_238 {
        Some(burn) => state.add_hacd_bid_burn(burn)?,
        None => state.read().get_hacd_bid_burn_238()?,
    };
    with_mint_total(&mut state, |ttcount| {
        total_add_diamond_number(&mut ttcount.minted_diamond, 1, "minted_diamond")?;
        ttcount.hacd_bid_burn_238 = burn_acc;
        Ok(())
    })?;
    let features = ctx.receipt_features();
    if features.any(crate::receipt::DIAMOND_MINT) {
        ctx.record_event(
            crate::receipt::MainnetEvent::DiamondMinted(crate::receipt::DiamondMinted {
                average_bid_burn: diasmelt.average_bid_burn,
                life_gene: diasmelt.life_gene,
            })
            .into_event(),
        );
    }
    if features.any(protocol::receipt::BURN) && address == BLACKHOLE_ADDR {
        let diamonds = field::DiamondNameListMax200::one(name);
        if let Ok(diamonds) = diamonds {
            ctx.record_event(
                protocol::receipt::EventData::Burn {
                    owner: address,
                    asset: base::TransferAsset::Diamond(diamonds),
                    kind: 4,
                }
                .into(),
            );
        }
    }
    Ok(ActOut {
        gas: Encode::size(mint) as u32,
        ret: Vec::new(),
        op: None,
    })
}
