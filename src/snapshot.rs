//! Verifiable state snapshots, for fast sync.
//!
//! A [`Snapshot`] holds everything a node needs to continue the chain from
//! block `h` without replaying the blocks before it: block `h` itself, the
//! world state after it, and the consensus state after it. Block `h`'s
//! header commits to both halves (the accounts through `state_root`, the
//! rest through `consensus_root`), so a snapshot fetched from an untrusted
//! peer is checked against a single trusted block hash.
//!
//! That hash is the weak-subjectivity checkpoint: the operator takes a
//! recent finalized block hash from a source they trust (their own node, an
//! explorer, a colleague) and passes it as `--trusted-block height:hash`.
//! Everything after the checkpoint is verified as usual: block `h + 1`
//! carries a commit for `h` that must verify against the restored voter set.
//!
//! Snapshots travel as one bincode blob, served in [`CHUNK_SIZE`] pieces over
//! JSON-RPC (`nexora_getSnapshotInfo`, `nexora_getSnapshotChunk`).
//!
//! The accounts come in strictly increasing address order. [`SnapshotStream`]
//! reads them one at a time, so a restore writes them to disk as it goes
//! instead of holding the state in memory
//! ([`crate::chain::Blockchain::restore_encoded`]).

use crate::consensus::{ActivityScorer, RandomnessBeacon};
use crate::crypto::{Address, Hash};
use crate::encoding::{domain, Encoder};
use crate::state::WorldState;
use crate::types::account::Account;
use crate::types::block::Block;
use crate::validators::ValidatorSet;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Bytes per served chunk.
pub const CHUNK_SIZE: usize = 1 << 20;

/// Largest snapshot a node will download or decode.
pub const MAX_SNAPSHOT_BYTES: u64 = 8 << 30;

/// Leading bytes of an encoded snapshot: a magic tag and the format version.
/// Version 2 added anchor bonds to the validator sets, version 3 anchor
/// proposals, version 4 the scorer's previous epoch root.
const MAGIC: &[u8; 4] = b"NXS4";

/// What `BlockHeader::consensus_root` commits to. `voters` is the set that
/// votes on the block (the set after its parent), so a node restored from a
/// snapshot can verify the commit for the snapshot block.
pub fn consensus_root(
    validators: &ValidatorSet,
    scorer: &ActivityScorer,
    beacon: &RandomnessBeacon,
    total_burned: u128,
    voters: &ValidatorSet,
) -> Hash {
    consensus_root_of(
        &validators.commitment(),
        &scorer.commitment(),
        &beacon.commitment(),
        total_burned,
        &voters.commitment(),
    )
}

/// [`consensus_root`] from the parts' commitments, as a light client that
/// holds only some of the parts computes it.
pub fn consensus_root_of(
    validators: &Hash,
    scorer: &Hash,
    beacon: &Hash,
    total_burned: u128,
    voters: &Hash,
) -> Hash {
    let mut e = Encoder::new(domain::CONSENSUS_ROOT);
    e.hash(validators)
        .hash(scorer)
        .hash(beacon)
        .u128(total_burned)
        .hash(voters);
    e.digest()
}

/// The chain as of one block. Building one is cheap (the world state is a
/// persistent tree, cloned in O(1)); encoding it writes every account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// The block the snapshot is taken at.
    pub block: Block,
    /// The world state after `block`.
    pub state: WorldState,
    /// The validator set after `block`.
    pub validators: ValidatorSet,
    /// The activity scorer after `block`. Its config is replaced with the
    /// local one on restore.
    pub scorer: ActivityScorer,
    /// The randomness beacon after `block`.
    pub beacon: RandomnessBeacon,
    /// NXR burned up to and including `block`.
    pub total_burned: u128,
    /// The set that votes on `block`.
    pub voters: ValidatorSet,
}

impl Snapshot {
    pub fn height(&self) -> u64 {
        self.block.header.height
    }

    pub fn block_hash(&self) -> Hash {
        self.block.hash()
    }

    /// Check the snapshot against a trusted hash of its block.
    pub fn verify(&self, chain_id: &str, trusted: Hash) -> Result<(), String> {
        verify_block(&self.block, chain_id, trusted)?;
        verify_state_root(&self.block, self.state.state_root())?;
        SnapshotTail {
            validators: self.validators.clone(),
            scorer: self.scorer.clone(),
            beacon: self.beacon.clone(),
            total_burned: self.total_burned,
            voters: self.voters.clone(),
        }
        .verify(&self.block)
    }

    fn codec(limit: u64) -> impl Options {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(limit)
            .reject_trailing_bytes()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        Self::codec(MAX_SNAPSHOT_BYTES)
            .serialize_into(&mut bytes, self)
            .expect("snapshot serializes");
        bytes
    }

    /// Decode untrusted bytes. Decoding never reads past `bytes`, so a lying
    /// length prefix fails instead of allocating.
    pub fn decode(bytes: &[u8]) -> Result<Snapshot, String> {
        let body = body(bytes)?;
        Self::codec(body.len() as u64)
            .deserialize(body)
            .map_err(|e| format!("Snapshot does not decode: {e}"))
    }
}

fn body(bytes: &[u8]) -> Result<&[u8], String> {
    if bytes.starts_with(b"NXS") && !bytes.starts_with(MAGIC) {
        return Err(
            "Snapshot is in another format version; take one with this release".to_string(),
        );
    }
    bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| "Not a Nexora snapshot (bad magic)".to_string())
}

/// Check a snapshot's block against a trusted hash of it.
fn verify_block(block: &Block, chain_id: &str, trusted: Hash) -> Result<(), String> {
    let header = &block.header;
    if header.chain_id != chain_id {
        return Err("Snapshot is for another chain".to_string());
    }
    if header.height == 0 {
        return Err("Snapshot is of genesis; start from the genesis file".to_string());
    }
    if block.hash() != trusted {
        return Err("Snapshot block does not match the trusted hash".to_string());
    }
    if !block.verify_tx_root() || !block.verify_evidence_root() {
        return Err("Snapshot block body does not match its header".to_string());
    }
    Ok(())
}

/// Check that the accounts a snapshot carried have its block's root.
pub fn verify_state_root(block: &Block, root: Hash) -> Result<(), String> {
    if root != block.header.state_root {
        return Err("Snapshot accounts do not match the block's state_root".to_string());
    }
    Ok(())
}

/// What follows the accounts in a snapshot: the consensus state.
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotTail {
    pub validators: ValidatorSet,
    pub scorer: ActivityScorer,
    pub beacon: RandomnessBeacon,
    pub total_burned: u128,
    pub voters: ValidatorSet,
}

impl SnapshotTail {
    /// Check the consensus state against the snapshot's block.
    pub fn verify(&self, block: &Block) -> Result<(), String> {
        let root = consensus_root(
            &self.validators,
            &self.scorer,
            &self.beacon,
            self.total_burned,
            &self.voters,
        );
        if root != block.header.consensus_root {
            return Err("Snapshot consensus state does not match the block".to_string());
        }
        Ok(())
    }
}

/// Decode one value from the front of `rest`, never reading past it.
fn read<T: serde::de::DeserializeOwned>(rest: &mut &[u8], what: &str) -> Result<T, String> {
    Snapshot::codec(rest.len() as u64)
        .deserialize_from(rest)
        .map_err(|e| format!("Snapshot does not decode ({what}): {e}"))
}

/// An encoded snapshot read one part at a time: the block on opening, then
/// the accounts (as an iterator), then the rest with [`Self::finish`]. The
/// accounts must be non-empty and in strictly increasing address order, as
/// [`Snapshot::encode`] writes them, so each address appears once.
pub struct SnapshotStream<'a> {
    rest: &'a [u8],
    /// The block the snapshot is taken at.
    pub block: Block,
    /// Accounts the stream says are still to come.
    remaining: u64,
    last: Option<Address>,
    failed: bool,
}

impl<'a> SnapshotStream<'a> {
    /// Read the block, and check it against a trusted hash of it, before
    /// any account is read.
    pub fn open(bytes: &'a [u8], chain_id: &str, trusted: Hash) -> Result<Self, String> {
        let mut rest = body(bytes)?;
        let block: Block = read(&mut rest, "block")?;
        verify_block(&block, chain_id, trusted)?;
        let remaining = read(&mut rest, "account count")?;
        Ok(SnapshotStream {
            rest,
            block,
            remaining,
            last: None,
            failed: false,
        })
    }

    fn read<T: serde::de::DeserializeOwned>(&mut self, what: &str) -> Result<T, String> {
        read(&mut self.rest, what)
    }

    /// The block and the consensus state, once every account has been
    /// read. The bytes must end there.
    pub fn finish(mut self) -> Result<(Block, SnapshotTail), String> {
        if self.failed {
            return Err("Snapshot accounts did not decode".to_string());
        }
        if self.remaining > 0 {
            return Err("Snapshot accounts were not all read".to_string());
        }
        let tail: SnapshotTail = self.read("consensus state")?;
        if !self.rest.is_empty() {
            return Err("Snapshot has trailing bytes".to_string());
        }
        tail.verify(&self.block)?;
        Ok((self.block, tail))
    }
}

impl Iterator for SnapshotStream<'_> {
    type Item = Result<(Address, Account), String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.failed {
            return None;
        }
        self.remaining -= 1;
        let read = self
            .read::<(Address, Account)>("account")
            .and_then(|(address, account)| {
                if account.is_empty() {
                    return Err("Snapshot holds an empty account".to_string());
                }
                if self.last.is_some_and(|last| last >= address) {
                    return Err("Snapshot accounts are not in increasing address order".to_string());
                }
                self.last = Some(address);
                Ok((address, account))
            });
        self.failed = read.is_err();
        Some(read)
    }
}

/// An encoded snapshot, ready to serve in chunks.
#[derive(Debug, Clone)]
pub struct EncodedSnapshot {
    pub height: u64,
    pub block_hash: Hash,
    /// Hash of `bytes`, so a downloader can tell a corrupted transfer from a
    /// bad snapshot before decoding.
    pub digest: Hash,
    pub bytes: Arc<Vec<u8>>,
}

impl EncodedSnapshot {
    pub fn new(snapshot: &Snapshot) -> Self {
        let bytes = snapshot.encode();
        EncodedSnapshot {
            height: snapshot.height(),
            block_hash: snapshot.block_hash(),
            digest: Hash::compute(&bytes),
            bytes: Arc::new(bytes),
        }
    }

    pub fn chunk_count(&self) -> usize {
        self.bytes.len().div_ceil(CHUNK_SIZE)
    }

    pub fn chunk(&self, index: usize) -> Option<&[u8]> {
        let start = index.checked_mul(CHUNK_SIZE)?;
        if start >= self.bytes.len() {
            return None;
        }
        let end = (start + CHUNK_SIZE).min(self.bytes.len());
        Some(&self.bytes[start..end])
    }
}
