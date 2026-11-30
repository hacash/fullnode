//! `P2SHScriptProve` (kind 46) top-level action + P2SH lock-script hashing helpers, ported
//! from dev: field-crate macros replaced with manual `Encode`/`Decode` structs and local hashing helpers.

use base::P2sh;
use field::{Address, BytesW2, Encode, Hash, Reader, Uint1, Uint2};
use ripemd::{Digest, Ripemd160};
use sha3::Sha3_256;
use sys::{Ret, errf};

use crate::contract::ContractAddrListW1;
use crate::rt::CodeConf;
#[cfg(feature = "execute")]
use crate::rt::{GasExtra, SpaceCap};

// ================================ PosiHash / MerkelStuffs ================================

/// One Merkle proof step: sibling hash + left/right position.
/// `posi==0` -> sibling on the LEFT, `posi==1` -> sibling on the RIGHT.
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct PosiHash {
    pub posi: Uint1,
    pub hash: Hash,
}

/// Merkle proof path (list of `PosiHash` siblings).
pub type MerkelStuffs = field::ListW1<PosiHash>;

// ================================ UnlockScript / ScriptmhCalc ================================

pub struct UnlockScript {
    pub(crate) codeconf: u8,
    pub(crate) stuff: Vec<u8>,
    pub(crate) witness: Vec<u8>,
}

/// Result of `scriptmh` derivation for a P2SH lock script. Leaf: `sha3("p2sh_leaf_"||libs||codeconf||lockbox)`;
/// branch i: `sha3("p2sh_branch_"||left||right)` (order from `posi`); address = `Address::VERSION_SCRIPTMH` `scriptmh` of `ripemd160(root_sha3)`.
#[derive(Debug, Clone)]
pub struct ScriptmhCalc {
    /// Final `SCRIPTMH` address (`Address::VERSION_SCRIPTMH`).
    pub address: Address,
    /// `ripemd160(root_sha3)` that becomes the address payload (20 bytes).
    pub payload20: [u8; 20],
    /// SHA3-256 chain. `sha3_path[0]` is the leaf hash, `sha3_path.last()` is the root hash.
    pub sha3_path: Vec<Hash>,
}

impl P2sh for UnlockScript {
    fn code_conf(&self) -> u8 {
        self.codeconf
    }
    fn code_stuff(&self) -> &[u8] {
        &self.stuff
    }
    fn witness(&self) -> &[u8] {
        &self.witness
    }
}

// ================================ P2shEntryPayload ================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2shEntryPayload {
    pub state_addr: Address,
    pub libs: ContractAddrListW1,
    pub codes: BytesW2,
}

impl P2shEntryPayload {
    pub fn parse(payload: &[u8]) -> Ret<Self> {
        let mut r = Reader::new(payload);
        let state_addr: Address = r.read()?;
        must_scriptmh(&state_addr)?;
        let libs: ContractAddrListW1 = r.read()?;
        let codes = BytesW2::from(payload[r.used()..].to_vec())?;
        Ok(Self {
            state_addr,
            libs,
            codes,
        })
    }

    pub fn build(state_addr: Address, libs: ContractAddrListW1, codes: BytesW2) -> Ret<Vec<u8>> {
        must_scriptmh(&state_addr)?;
        let mut out = state_addr.encode();
        out.extend(libs.encode());
        out.extend_from_slice(codes.as_vec());
        Ok(out)
    }

    #[cfg(feature = "execute")]
    pub fn verify_unlock_inputs(
        &self,
        block_height: u64,
        gst: &GasExtra,
        cap: &SpaceCap,
        codeconf: CodeConf,
        witness: &BytesW2,
        registry: &dyn base::ExecutionServices,
    ) -> Ret<()> {
        P2SHScriptProve::verify_unlock_inputs(
            block_height,
            gst,
            cap,
            &self.libs,
            codeconf,
            &self.codes,
            witness,
            registry,
        )
    }
}

// ================================ P2SHScriptProve ================================

#[base::action(kind = 46, tx_min = 3, scope = TOP, audit = "structured", code, ctor = none,
    description = |this: &P2SHScriptProve| {
        let raw = this.codeconf.uint();
        let type_name = match crate::action::codeconf_type_name(raw) {
            Ok(name) => name.to_owned(),
            Err(_) => format!("invalid codeconf {raw}"),
        };
        let libraries = this.adrlibs.as_list().iter().map(|addr| addr.to_readable()).collect::<Vec<_>>().join(", ");
        let mut desc = format!(
            "Prove P2SH script ({}, {} bytes): {} libraries [{}], {} merkle proof steps, witness {} bytes",
            type_name,
            this.lockbox.as_ref().len(),
            this.adrlibs.length(),
            if libraries.is_empty() { "none" } else { &libraries },
            this.merkels.length(),
            this.argvkey.as_ref().len()
        );
        if !this.marks.is_zero() {
            desc.push_str(&format!("; marks 0x{}", hex::encode(this.marks.as_bytes())));
        }
        desc
    })]
#[derive(PartialEq, Eq, Clone)]
pub struct P2SHScriptProve {
    // calc hash: script + calibs
    pub argvkey: BytesW2,            // unlock witness bytes (not executed)
    pub adrlibs: ContractAddrListW1, // lib address list for pure and codecall
    pub codeconf: Uint1,             // low 2 bits: CodeType, high 6 bits: reserved (must be 0)
    pub lockbox: BytesW2,            // verify bytecodes
    pub merkels: MerkelStuffs,
    pub marks: Fixed2, // zero
}

use field::Fixed2;

impl P2SHScriptProve {
    pub fn new() -> Self {
        Self {
            kind: Uint2::from(Self::KIND),
            argvkey: BytesW2::default(),
            adrlibs: ContractAddrListW1::default(),
            codeconf: Uint1::from(0),
            lockbox: BytesW2::default(),
            merkels: MerkelStuffs::default(),
            marks: Fixed2::default(),
        }
    }
}

impl P2SHScriptProve {
    /// Compute the `SCRIPTMH` address from `adrlibs`, `codeconf`, `lockbox`, and the Merkle proof
    /// path `merkels`; all hashed raw (`codeconf` one byte, lockbox/siblings without length prefixes).
    pub fn calc_scriptmh_from_lockbox(
        adrlibs: &ContractAddrListW1,
        codeconf: CodeConf,
        lockbox: &BytesW2,
        merkels: &MerkelStuffs,
    ) -> Ret<ScriptmhCalc> {
        let mut h = Hash::from(p2sh_sha3(
            [
                "p2sh_leaf_".as_bytes().to_vec(), // domain separator for safety
                adrlibs.encode(),
                vec![codeconf.raw()],
                lockbox.to_vec(),
            ]
            .concat(),
        ));
        let mut path = vec![h];
        for step in merkels.as_list().iter() {
            let posi = step.posi.uint();
            if posi > 1 {
                return errf!("p2sh Merkle position {} invalid, must be 0 or 1", posi);
            }
            let ch = h;
            if step.hash == ch {
                return errf!("p2sh Merkle self pair is not allowed");
            }
            // left or right: posi==0 means sibling on the left, posi==1 means sibling on the right.
            let pair = maybe!(posi == 0, [step.hash, ch], [ch, step.hash]);
            let mut buf: Vec<u8> = "p2sh_branch_".as_bytes().to_vec(); // domain separator for safety
            for a in pair.iter() {
                buf.extend_from_slice(a.as_bytes());
            }
            h = Hash::from(p2sh_sha3(buf));
            path.push(h);
        }
        let payload20 = p2sh_ripemd160(h.as_bytes());
        Ok(ScriptmhCalc {
            address: create_scriptmh_addr(payload20),
            payload20,
            sha3_path: path,
        })
    }

    #[cfg(feature = "execute")]
    fn verify_adrlibs(cap: &SpaceCap, adrlibs: &ContractAddrListW1) -> Ret<()> {
        let libs = adrlibs.as_list();
        if libs.len() > cap.library {
            return errf!("p2sh libs overflow (>={})", cap.library);
        }
        if !libs.iter().all(|a| a.is_contract()) {
            return errf!("contract libs invalid");
        }
        let mut libset = std::collections::HashSet::with_capacity(libs.len());
        for a in libs.iter() {
            if !libset.insert(*a) {
                return errf!("duplicate p2sh lib address '{}'", a.to_readable());
            }
        }
        Ok(())
    }

    #[cfg(feature = "execute")]
    // P1 exception (clippy::too_many_arguments): p2sh script derivation (consensus wire shape)
    #[allow(clippy::too_many_arguments)]
    pub fn verify_unlock_inputs(
        block_height: u64,
        gst: &GasExtra,
        cap: &SpaceCap,
        adrlibs: &ContractAddrListW1,
        codeconf: CodeConf,
        lockbox: &BytesW2,
        witness: &BytesW2,
        registry: &dyn base::ExecutionServices,
    ) -> Ret<()> {
        Self::verify_adrlibs(cap, adrlibs)?;
        Self::verify_lockbox_bytes(cap, lockbox.as_vec())?;
        crate::contract::convert_and_check(
            cap,
            gst,
            codeconf.code_type(),
            lockbox.as_vec(),
            block_height,
            registry,
        )
        .map_err(sys::Error::from)?;
        Self::verify_witness_bytes(cap, witness.as_vec())?;
        Ok(())
    }

    #[cfg(feature = "execute")]
    fn verify_lockbox_bytes(cap: &SpaceCap, lockbox: &[u8]) -> Ret<()> {
        if lockbox.len() > cap.p2sh_lockbox_size_max {
            return errf!(
                "p2sh lockbox bytes too long (>={})",
                cap.p2sh_lockbox_size_max
            );
        }
        Ok(())
    }

    #[cfg(feature = "execute")]
    pub fn verify_merkle_depth(cap: &SpaceCap, merkle_depth: usize) -> Ret<()> {
        if merkle_depth > cap.p2sh_merkle_depth_max {
            return errf!(
                "p2sh merkle depth overflow (>={})",
                cap.p2sh_merkle_depth_max
            );
        }
        Ok(())
    }

    #[cfg(feature = "execute")]
    fn verify_witness_bytes(cap: &SpaceCap, witness: &[u8]) -> Ret<()> {
        if witness.len() > cap.value_size {
            return errf!("p2sh witness bytes too long");
        }
        Ok(())
    }

    #[cfg(feature = "execute")]
    pub(crate) fn get_merkel(&self) -> Ret<Address> {
        let codeconf = CodeConf::parse(self.codeconf.uint()).map_err(sys::Error::from)?;
        Ok(
            Self::calc_scriptmh_from_lockbox(
                &self.adrlibs,
                codeconf,
                &self.lockbox,
                &self.merkels,
            )?
            .address,
        )
    }
}

// ================================ hashing helpers ================================

pub(crate) fn p2sh_sha3(data: impl AsRef<[u8]>) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

pub(crate) fn p2sh_ripemd160(data: impl AsRef<[u8]>) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

/// Construct a scriptmh-version address carrying the given 20-byte payload.
pub(crate) fn create_scriptmh_addr(payload20: [u8; 20]) -> Address {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_SCRIPTMH;
    raw[1..].copy_from_slice(&payload20);
    Address::from(raw)
}

fn must_scriptmh(addr: &Address) -> Ret<()> {
    if !addr.is_scriptmh() {
        return errf!("address {} is not scriptmh type", addr.to_readable());
    }
    Ok(())
}

#[cfg(test)]
mod schema_tests {
    use super::*;
    use field::{Decode, Encode, FieldWire, FieldWireShape, StructSchemaProvider, ToJSON};

    #[test]
    fn posi_hash_is_a_named_struct_not_fixed_33() {
        assert_eq!(PosiHash::WIRE, FieldWire::Struct("PosiHash"));
        let schema = PosiHash::STRUCT_SCHEMA;
        assert_eq!(schema.name, "PosiHash");
        assert_eq!(schema.fields[0].name, "posi");
        assert_eq!(schema.fields[0].wire, FieldWire::U8);
        assert_eq!(schema.fields[1].name, "hash");
        assert_eq!(schema.fields[1].wire, FieldWire::Fixed(32));
    }

    #[test]
    fn posi_hash_binary_stays_33_bytes_and_json_is_object() {
        let step = PosiHash {
            posi: Uint1::from(1),
            hash: Hash::from([7u8; 32]),
        };
        let bytes = step.encode();
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..], &[7u8; 32]);
        let (back, used) = PosiHash::decode(&bytes).unwrap();
        assert_eq!(used, 33);
        assert_eq!(back, step);

        let json = step.to_json();
        assert!(json.starts_with('{'), "{json}");
        assert!(json.contains("\"posi\":1"), "{json}");
        assert!(json.contains("\"hash\":"), "{json}");
    }
}
