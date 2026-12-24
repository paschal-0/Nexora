//! Activity proof types for the PoRA consensus.
//!
//! Every block contains an `ActivityProof` that commits to the activity
//! scores of all clusters. These scores are computed independently by all
//! nodes from on-chain data — they are NOT self-reported by clusters.

use crate::crypto::hash::{merkle_root, Hash};
use crate::encoding::{domain, Encoder};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};

/// The activity proof embedded in each block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityProof {
    /// The epoch this proof covers.
    pub epoch: u64,

    /// Activity scores for each cluster in this epoch.
    pub cluster_scores: Vec<ClusterScore>,

    /// Merkle root of all cluster scores (for compact verification).
    pub score_merkle_root: Hash,

    /// VRF seed used for weighted-random cluster selection.
    pub vrf_seed: Hash,
}

impl ActivityProof {
    /// Create a new activity proof from cluster scores.
    pub fn new(epoch: u64, cluster_scores: Vec<ClusterScore>, vrf_seed: Hash) -> Self {
        let score_hashes: Vec<Hash> = cluster_scores.iter().map(|cs| cs.hash()).collect();
        let root = merkle_root(&score_hashes);

        ActivityProof {
            epoch,
            cluster_scores,
            score_merkle_root: root,
            vrf_seed,
        }
    }

    /// Verify that the merkle root matches the cluster scores.
    pub fn verify_merkle_root(&self) -> bool {
        let score_hashes: Vec<Hash> = self.cluster_scores.iter().map(|cs| cs.hash()).collect();
        let computed_root = merkle_root(&score_hashes);
        computed_root == self.score_merkle_root
    }

    /// Get the total activity across all clusters.
    pub fn total_activity(&self) -> u64 {
        self.cluster_scores.iter().map(|cs| cs.raw_score).sum()
    }

    /// Find the score for a specific cluster.
    pub fn score_for(&self, cluster_id: ClusterId) -> Option<&ClusterScore> {
        self.cluster_scores
            .iter()
            .find(|cs| cs.cluster_id == cluster_id)
    }
}

/// Activity score for a single cluster in an epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterScore {
    /// Which cluster this score belongs to.
    pub cluster_id: ClusterId,

    /// Number of valid transactions processed.
    pub tx_count: u64,

    /// Total value of transactions (in base NXR units).
    pub tx_value: u128,

    /// Number of unique signers (addresses with min bond).
    pub unique_signers: u64,

    /// Number of unique contract interactions.
    pub contract_calls: u64,

    /// Number of cross-cluster transactions.
    pub cross_cluster_tx: u64,

    /// The computed raw activity score.
    pub raw_score: u64,

    /// Normalized score (raw / moving average of last N epochs).
    /// Represented as basis points: 10000 = 1.0x.
    pub normalized_score: u64,
}

impl ClusterScore {
    /// Activity score weight constants.
    ///
    /// Stored as basis points so score calculation is deterministic on every
    /// platform. `2_500` means 25%.
    pub const W_TX_COUNT_BPS: u64 = 2_500;
    pub const W_TX_VALUE_BPS: u64 = 2_000;
    pub const W_UNIQUE_SIGNERS_BPS: u64 = 2_500;
    pub const W_CONTRACT_CALLS_BPS: u64 = 1_500;
    pub const W_CROSS_CLUSTER_BPS: u64 = 1_500;

    /// Minimum floor for cluster selection probability (in basis points).
    /// 500 = 5%.
    pub const MIN_FLOOR_BPS: u64 = 500;

    /// Compute the raw activity score from individual metrics.
    pub fn compute_raw_score(
        tx_count: u64,
        tx_value: u128,
        unique_signers: u64,
        contract_calls: u64,
        cross_cluster_tx: u64,
    ) -> u64 {
        // Normalize tx_value to a reasonable scale (divide by 10^9 to get NXR units)
        let normalized_value = (tx_value / 1_000_000_000) as u64;

        let weighted_sum = tx_count as u128 * Self::W_TX_COUNT_BPS as u128
            + normalized_value as u128 * Self::W_TX_VALUE_BPS as u128
            + unique_signers as u128 * Self::W_UNIQUE_SIGNERS_BPS as u128
            + contract_calls as u128 * Self::W_CONTRACT_CALLS_BPS as u128
            + cross_cluster_tx as u128 * Self::W_CROSS_CLUSTER_BPS as u128;

        (weighted_sum / 10_000) as u64
    }

    /// Compute a deterministic hash of this score (for Merkle tree).
    pub fn hash(&self) -> Hash {
        let mut e = Encoder::new(domain::CLUSTER_SCORE);
        e.u8(self.cluster_id.0)
            .u64(self.tx_count)
            .u128(self.tx_value)
            .u64(self.unique_signers)
            .u64(self.contract_calls)
            .u64(self.cross_cluster_tx)
            .u64(self.raw_score)
            .u64(self.normalized_score);
        e.digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_scores() -> Vec<ClusterScore> {
        vec![
            ClusterScore {
                cluster_id: ClusterId::AFRICA,
                tx_count: 100,
                tx_value: 50_000_000_000, // 50 NXR
                unique_signers: 30,
                contract_calls: 10,
                cross_cluster_tx: 5,
                raw_score: ClusterScore::compute_raw_score(100, 50_000_000_000, 30, 10, 5),
                normalized_score: 10_000,
            },
            ClusterScore {
                cluster_id: ClusterId::EUROPE,
                tx_count: 200,
                tx_value: 100_000_000_000,
                unique_signers: 80,
                contract_calls: 40,
                cross_cluster_tx: 20,
                raw_score: ClusterScore::compute_raw_score(200, 100_000_000_000, 80, 40, 20),
                normalized_score: 12_000, // 1.2x (growing region)
            },
        ]
    }

    #[test]
    fn test_activity_proof_creation() {
        let scores = make_test_scores();
        let proof = ActivityProof::new(1, scores, Hash::compute(b"seed"));
        assert_eq!(proof.epoch, 1);
        assert_eq!(proof.cluster_scores.len(), 2);
        assert!(!proof.score_merkle_root.is_zero());
    }

    #[test]
    fn test_activity_proof_merkle_verification() {
        let scores = make_test_scores();
        let proof = ActivityProof::new(1, scores, Hash::compute(b"seed"));
        assert!(proof.verify_merkle_root());
    }

    #[test]
    fn test_activity_proof_tampered() {
        let scores = make_test_scores();
        let mut proof = ActivityProof::new(1, scores, Hash::compute(b"seed"));
        // Tamper with a score
        proof.cluster_scores[0].tx_count = 999;
        assert!(
            !proof.verify_merkle_root(),
            "Tampered proof must fail verification"
        );
    }

    #[test]
    fn test_raw_score_computation() {
        let score = ClusterScore::compute_raw_score(100, 50_000_000_000, 30, 10, 5);
        // 100*0.25 + 50*0.20 + 30*0.25 + 10*0.15 + 5*0.15
        // = 25 + 10 + 7.5 + 1.5 + 0.75 = 44.75 → 44
        assert_eq!(score, 44);
    }

    #[test]
    fn test_score_for_cluster() {
        let scores = make_test_scores();
        let proof = ActivityProof::new(1, scores, Hash::compute(b"seed"));
        let africa = proof.score_for(ClusterId::AFRICA);
        assert!(africa.is_some());
        assert_eq!(africa.unwrap().tx_count, 100);

        let asia = proof.score_for(ClusterId::ASIA);
        assert!(asia.is_none());
    }

    #[test]
    fn test_total_activity() {
        let scores = make_test_scores();
        let proof = ActivityProof::new(1, scores, Hash::compute(b"seed"));
        let total = proof.total_activity();
        assert!(total > 0);
    }
}
