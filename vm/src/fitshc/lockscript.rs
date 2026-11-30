//! Compiled `lockscript` artifacts: per-leaf lockbox + source-order merkle.

use crate::action::{MerkelStuffs, P2shLeafSpec, P2shMerkleTree, P2shTool};
use crate::contract::ContractAddrListW1;
use crate::rt::CodeConf;
use crate::value::ContractAddress;
use field::{Address, BytesW2, Hash};
use sys::Ret;

/// One compiled merkle leaf of a `lockscript` block, source-order index.
#[derive(Debug, Clone)]
pub struct CompiledLockscriptLeaf {
    pub index: usize,
    pub name: String,
    pub lockbox: Vec<u8>,
    pub leaf_hash: Hash,
    pub proof: MerkelStuffs,
    pub libs: Vec<Address>,
    pub codeconf: CodeConf,
}

/// One compiled `lockscript Name { .. }` block.
#[derive(Debug, Clone)]
pub struct CompiledLockscript {
    pub name: String,
    pub address: Address,
    pub codeconf: u8,
    pub leaves: Vec<CompiledLockscriptLeaf>,
    pub tree: P2shMerkleTree,
}

/// Leaf captured during sequential parse, before the merkle tree is built.
#[derive(Debug, Clone)]
pub struct PendingLockscriptLeaf {
    pub name: String,
    pub lockbox: Vec<u8>,
    pub codeconf: CodeConf,
    pub libs: Vec<Address>,
}

pub fn finish_lockscript(
    name: String,
    pending: Vec<PendingLockscriptLeaf>,
) -> Ret<CompiledLockscript> {
    let mut specs = Vec::with_capacity(pending.len());
    for leaf in &pending {
        let addrs: Vec<ContractAddress> = leaf
            .libs
            .iter()
            .map(|a| ContractAddress::from_addr(*a))
            .collect::<Ret<Vec<_>>>()?;
        let adrlibs = ContractAddrListW1::from(addrs)?;
        specs.push(P2shLeafSpec {
            adrlibs,
            codeconf: leaf.codeconf,
            lockbox: BytesW2::from(leaf.lockbox.clone())?,
        });
    }
    let tree = P2shTool::build_source_order_tree(specs)?;
    let mut leaves = Vec::with_capacity(pending.len());
    for (i, p) in pending.into_iter().enumerate() {
        let hashed = &tree.leaves()[i];
        leaves.push(CompiledLockscriptLeaf {
            index: i,
            name: p.name,
            lockbox: p.lockbox,
            leaf_hash: hashed.leaf_hash,
            proof: tree.proof_for_index(i)?,
            libs: p.libs,
            codeconf: p.codeconf,
        });
    }
    let codeconf = leaves.first().map(|l| l.codeconf.raw()).unwrap_or(0);
    Ok(CompiledLockscript {
        name,
        address: tree.address(),
        codeconf,
        leaves,
        tree,
    })
}

/// Canonical bytes `fitshc verify` compares. Source order, not merkle order.
///
/// ```text
/// for each leaf:
///   codeconf: u8
///   library count: u8
///   library addresses
///   lockbox length: u16 big-endian
///   lockbox bytes
/// ```
pub fn encode_lockscript_bytes(script: &CompiledLockscript) -> Vec<u8> {
    let mut out = Vec::new();
    for leaf in &script.leaves {
        out.push(leaf.codeconf.raw());
        out.push(leaf.libs.len() as u8);
        for addr in &leaf.libs {
            out.extend_from_slice(addr.as_bytes());
        }
        let len = leaf.lockbox.len() as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&leaf.lockbox);
    }
    out
}
