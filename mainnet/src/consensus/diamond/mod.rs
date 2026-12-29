//! Diamond proof, difficulty and reward address checks.

mod round;
pub use round::DiamondRound;

use base::corestate::BLACKHOLE_ADDR;
use field::{Address, DiamondName, DiamondNumber, Fixed8, Hash};
use sys::Ret;
use x16rs::H32S;

const DIAMOND_HASH_BASE_CHARS: [u8; 17] = *b"0WTYUIAHXVMEKBSZN";
const DIAMOND_HASH_BASE_CHAR_NUM: usize = DIAMOND_HASH_BASE_CHARS.len();

const DMD_L: usize = 10;
const DMD_M: usize = 16;
const DMD_N: usize = DMD_M - DMD_L;

pub fn check_diamond_hash_result(hxval: &[u8; DMD_M]) -> Option<[u8; DMD_N]> {
    for a in &hxval[..DMD_L] {
        if *a != b'0' {
            return None;
        }
    }
    for a in &hxval[DMD_L..DMD_M] {
        if *a == b'0' || !DIAMOND_HASH_BASE_CHARS.contains(a) {
            return None;
        }
    }
    Some(hxval[DMD_L..DMD_M].try_into().unwrap())
}

pub(crate) fn check_diamond_difficulty(
    number: u32,
    sha3hx: &[u8; H32S],
    x16rshx: &[u8; H32S],
) -> bool {
    const MODIFFBITS: [u8; H32S] = [
        128, 132, 136, 140, 144, 148, 152, 156, 160, 164, 168, 172, 176, 180, 184, 188, 192, 196,
        200, 204, 208, 212, 216, 220, 224, 228, 232, 236, 240, 244, 248, 252,
    ];

    let sha3_required_leading = number as usize / 42_000;
    let sha3_max_byte = 255 - (number / 65_536).min(255) as u8;
    for i in 0..H32S {
        if i < sha3_required_leading && sha3hx[i] >= MODIFFBITS[i] {
            return false;
        }
        if sha3hx[i] > sha3_max_byte {
            return false;
        }
    }

    let mut remaining_diff = number as usize / 3277;
    for a in x16rshx {
        if remaining_diff < 255 {
            if (*a as usize) + remaining_diff > 255 {
                return false;
            }
            return true;
        } else if *a != 0 {
            return false;
        } else {
            remaining_diff -= 255;
        }
    }
    false
}

pub(crate) fn verify_diamond_hash(
    number: u32,
    first_hash: &[u8; H32S],
    medium_hash: &[u8; H32S],
    diamond_string: &[u8; DMD_M],
) -> Ret<DiamondName> {
    if !check_diamond_difficulty(number, first_hash, medium_hash) {
        return Err(sys::errf!("diamond difficulty does not match"));
    }
    let Some(name) = check_diamond_hash_result(diamond_string) else {
        return Err(sys::errf!(
            "diamond hash result is not a valid diamond name"
        ));
    };
    Ok(DiamondName::from(name))
}

pub fn mine_diamond_hash_repeat(number: u32) -> i32 {
    (number / 8192 + 1) as i32
}

pub fn diamond_hash(bshash: &[u8; H32S]) -> [u8; DMD_M] {
    let mut result_hash = [0u8; DMD_M];
    let mut base_idx: u32 = 13;
    for i in 0..DMD_M {
        let product = base_idx * (bshash[i * 2] as u32) * (bshash[i * 2 + 1] as u32);
        base_idx = product % DIAMOND_HASH_BASE_CHAR_NUM as u32;
        result_hash[i] = DIAMOND_HASH_BASE_CHARS[base_idx as usize];
        if base_idx == 0 {
            base_idx = 13;
        }
    }
    result_hash
}

pub(crate) fn mine_diamond(
    number: DiamondNumber,
    prevblockhash: &Hash,
    nonce: &Fixed8,
    address: &Address,
    custom_message: &Hash,
) -> ([u8; H32S], [u8; H32S], [u8; DMD_M]) {
    let (seed_hash, result_hash) = DiamondRound {
        number,
        prev_hash: *prevblockhash,
    }
    .hashes(*address, *nonce, *custom_message);
    let diamond_str = diamond_hash(&result_hash);
    (seed_hash, result_hash, diamond_str)
}

/// The mint reward address must not be a system (unknown-privkey) address
/// unless it is the blackhole (old `check_transfer_recipient_allowed`).
pub fn verify_diamond_reward(to: Address) -> sys::Rerr {
    if !crate::params::address_policy().is_signer(&to) {
        return Err(sys::errf!("diamond mint address must be PRIVAKEY type"));
    }
    if crate::params::address_policy().is_unknown(&to) && to != BLACKHOLE_ADDR {
        return Err(sys::errf!(
            "cannot transfer to system address {} (privakey unknown)",
            to.to_readable()
        ));
    }
    Ok(())
}
