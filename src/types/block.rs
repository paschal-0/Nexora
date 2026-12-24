//! Block and block header types for the Nexora blockchain.

use crate::crypto::hash::{merkle_root, Hash};
use crate::crypto::keys::Signature;
use crate::encoding::{domain, Encoder};
use crate::types::activity::ActivityProof;
use crate::types::cluster::ClusterId;
pub use crate::types::evidence::{evidence_root, Evidence};
use crate::types::transaction::SignedTransaction;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// A complete block in the Nexora blockchain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    /// The block header.
    pub header: BlockHeader,

    /// Ordered list of transactions included in this block.
    pub transactions: Vec<SignedTransaction>,

    /// Slashing evidence included in this block.
    pub evidence: Vec<Evidence>,

    /// BFT commit info from the previous block.
    pub last_commit: Option<CommitInfo>,
}

/// Proof material used to verify producer eligibility for a slot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VrfProof {
    pub output: Hash,
    pub proof: Vec<u8>,
}

impl VrfProof {
    pub fn empty() -> Self {
        VrfProof {
            output: Hash::ZERO,
            proof: Vec::new(),
        }
    }
}

/// The block header, containing all metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Protocol version.
    pub version: u32,

    /// Chain identifier (e.g., "nexora-mainnet-1").
    pub chain_id: String,

    /// Block height (0 = genesis). Increments by one per block.
    pub height: u64,

    /// Consensus slot this block was produced in. Slots advance with wall-clock
    /// time, so slots whose producer was offline are simply skipped: heights
    /// stay contiguous, slots need not.
    pub slot: u64,

    /// Unix timestamp in milliseconds. Must fall inside `slot`.
    pub timestamp: u64,

    /// Hash of the parent block.
    pub parent_hash: Hash,

    /// Merkle root of the world state after executing this block.
    pub state_root: Hash,

    /// Merkle root of the transactions in this block.
    pub tx_root: Hash,

    /// Merkle root of transaction receipts.
    pub receipts_root: Hash,

    /// Hash of `Block::last_commit` (`Hash::ZERO` when absent), so the header
    /// signature also covers the finality proof for the parent.
    pub last_commit_hash: Hash,

    /// Merkle root of `Block::evidence` (`Hash::ZERO` when there is none).
    pub evidence_root: Hash,

    /// Commitment to the consensus state after this block: the validator
    /// set, activity scorer, randomness beacon, total burned and the set that
    /// votes on this block (see `crate::snapshot::consensus_root`). With
    /// `state_root` it lets a node verify a snapshot against one trusted
    /// header. `Hash::ZERO` for genesis, whose state comes from the genesis
    /// file.
    pub consensus_root: Hash,

    /// Base fee per gas in force for this block, derived from the parent
    /// (see `crate::economics`). Burned on every unit of gas used.
    pub base_fee: u64,

    /// Gas used by this block's successful transactions.
    pub gas_used: u64,

    /// PoRA activity proof (cluster scores + VRF seed).
    pub activity_proof: ActivityProof,

    /// The validator who produced this block.
    pub producer: ValidatorId,

    /// The cluster the producer belongs to.
    pub producer_cluster: ClusterId,

    /// Proof that the producer was legitimately selected for this slot.
    pub vrf_proof: VrfProof,

    /// Producer's signature over the header hash.
    pub signature: Signature,
}

impl BlockHeader {
    /// Compute the canonical hash of this block header (excludes the signature field).
    pub fn hash(&self) -> Hash {
        let bytes = self.signable_bytes();
        Hash::compute(&bytes)
    }

    /// Produce the bytes that are signed (everything except the signature).
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new(domain::BLOCK_HEADER);
        e.u32(self.version)
            .str(&self.chain_id)
            .u64(self.height)
            .u64(self.slot)
            .u64(self.timestamp)
            .hash(&self.parent_hash)
            .hash(&self.state_root)
            .hash(&self.tx_root)
            .hash(&self.receipts_root)
            .hash(&self.last_commit_hash)
            .hash(&self.evidence_root)
            .hash(&self.consensus_root)
            .u64(self.base_fee)
            .u64(self.gas_used)
            .u64(self.activity_proof.epoch)
            .hash(&self.activity_proof.score_merkle_root)
            .hash(&self.activity_proof.vrf_seed)
            .fixed(&self.producer.0 .0)
            .u8(self.producer_cluster.0)
            .hash(&self.vrf_proof.output)
            .bytes(&self.vrf_proof.proof);
        e.finish()
    }
}

impl Block {
    /// Compute the block hash (same as the header hash).
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    /// Verify that the `tx_root` in the header matches the actual transactions.
    pub fn verify_evidence_root(&self) -> bool {
        evidence_root(&self.evidence) == self.header.evidence_root
    }

    pub fn verify_tx_root(&self) -> bool {
        let tx_hashes: Vec<Hash> = self.transactions.iter().map(|tx| tx.hash()).collect();
        let computed_root = merkle_root(&tx_hashes);
        computed_root == self.header.tx_root
    }

    /// Get the number of transactions in this block.
    pub fn tx_count(&self) -> usize {
        self.transactions.len()
    }

    /// Create the genesis block for a given chain.
    pub fn genesis(chain_id: &str, timestamp: u64, activity_proof: ActivityProof) -> Self {
        let header = BlockHeader {
            version: 1,
            chain_id: chain_id.to_string(),
            height: 0,
            slot: 0,
            timestamp,
            parent_hash: Hash::ZERO,
            state_root: Hash::ZERO,
            tx_root: Hash::ZERO,
            receipts_root: Hash::ZERO,
            last_commit_hash: Hash::ZERO,
            evidence_root: Hash::ZERO,
            consensus_root: Hash::ZERO,
            base_fee: 0,
            gas_used: 0,
            activity_proof,
            producer: ValidatorId::from_address(crate::crypto::Address::ZERO),
            producer_cluster: ClusterId::AFRICA,
            vrf_proof: VrfProof::empty(),
            signature: Signature::zero(),
        };

        Block {
            header,
            transactions: Vec::new(),
            evidence: Vec::new(),
            last_commit: None,
        }
    }
}

/// Evidence of validator misbehavior (for slashing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    /// Block height this commit is for.
    pub height: u64,

    /// BFT round in which the block was committed.
    pub round: u32,

    /// The block hash that was committed.
    pub block_hash: Hash,

    /// Precommit signatures from validators.
    pub signatures: Vec<CommitSignature>,
}

/// A single validator's commit signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSignature {
    pub validator: ValidatorId,
    pub signature: Signature,
    pub timestamp: u64,
}

/// Hash committed to by `BlockHeader::last_commit_hash`.
pub fn commit_hash(commit: Option<&CommitInfo>) -> Hash {
    let Some(commit) = commit else {
        return Hash::ZERO;
    };
    let mut e = Encoder::new(domain::COMMIT);
    e.u64(commit.height)
        .u32(commit.round)
        .hash(&commit.block_hash)
        .u32(commit.signatures.len() as u32);
    for sig in &commit.signatures {
        e.fixed(&sig.validator.0 .0)
            .fixed(&sig.signature.to_bytes())
            .u64(sig.timestamp);
    }
    e.digest()
}

impl CommitInfo {
    /// Check if signed validator voting power reaches the BFT threshold.
    ///
    /// Counts each validator once and ignores signers outside `voting_power`.
    /// Does not check signatures; see `consensus::finality::verify_commit`.
    pub fn has_voting_power_quorum(&self, voting_power: &HashMap<ValidatorId, u128>) -> bool {
        let total_power: u128 = voting_power.values().sum();
        if total_power == 0 {
            return false;
        }

        let mut seen = HashSet::new();
        let signed_power: u128 = self
            .signatures
            .iter()
            .filter_map(|sig| {
                if seen.insert(sig.validator) {
                    voting_power.get(&sig.validator).copied()
                } else {
                    None
                }
            })
            .sum();

        // Strictly more than two thirds.
        signed_power.saturating_mul(3) > total_power.saturating_mul(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;
    use crate::crypto::Address;
    use crate::types::activity::{ActivityProof, ClusterScore};

    fn test_validator_id() -> ValidatorId {
        ValidatorId::from_address(Address::from_public_key(
            &PrivateKey::generate().public_key(),
        ))
    }

    fn make_genesis() -> Block {
        let scores = vec![ClusterScore {
            cluster_id: ClusterId::AFRICA,
            tx_count: 0,
            tx_value: 0,
            unique_signers: 0,
            contract_calls: 0,
            cross_cluster_tx: 0,
            raw_score: 0,
            normalized_score: 10_000,
        }];
        let proof = ActivityProof::new(0, scores, Hash::compute(b"genesis"));
        Block::genesis("nexora-testnet-1", 1000, proof)
    }

    #[test]
    fn test_genesis_block() {
        let genesis = make_genesis();
        assert_eq!(genesis.header.height, 0);
        assert_eq!(genesis.header.parent_hash, Hash::ZERO);
        assert_eq!(genesis.tx_count(), 0);
    }

    #[test]
    fn test_block_hash_deterministic() {
        let block = make_genesis();
        let h1 = block.hash();
        let h2 = block.hash();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_block_verify_tx_root_empty() {
        let block = make_genesis();
        // Genesis has zero tx_root and zero transactions
        assert!(block.verify_tx_root());
    }

    #[test]
    fn test_commit_voting_power_quorum_dedupes() {
        let v1 = test_validator_id();
        let v2 = test_validator_id();
        let v3 = test_validator_id();
        let commit = CommitInfo {
            height: 1,
            round: 0,
            block_hash: Hash::compute(b"block1"),
            signatures: vec![
                CommitSignature {
                    validator: v1,
                    signature: Signature::zero(),
                    timestamp: 1000,
                },
                CommitSignature {
                    validator: v1,
                    signature: Signature::zero(),
                    timestamp: 1001,
                },
            ],
        };

        // Counted once, v1 holds 40 of 100: no quorum. Counted twice it
        // would reach 80 and wrongly pass.
        let voting_power = HashMap::from([(v1, 40), (v2, 30), (v3, 30)]);
        assert!(!commit.has_voting_power_quorum(&voting_power));

        let mut with_v2 = commit.clone();
        with_v2.signatures.push(CommitSignature {
            validator: v2,
            signature: Signature::zero(),
            timestamp: 1002,
        });
        assert!(with_v2.has_voting_power_quorum(&voting_power));
    }
}
