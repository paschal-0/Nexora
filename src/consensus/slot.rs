//! Slot scheduling for PoRA consensus.
//!
//! Two deterministic weighted draws from the slot seed: first a cluster
//! (weighted by activity, with the floor applied), then a validator inside it
//! (weighted by stake, uptime and reputation).

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use crate::types::cluster::ClusterId;
use crate::types::validator::{ValidatorId, ValidatorInfo};

/// Slot scheduler that determines block producer for each slot.
pub struct SlotScheduler;

impl SlotScheduler {
    /// Select a cluster for the given slot based on weighted-random selection.
    ///
    /// `weights` is a list of `(ClusterId, weight)` where weight is in basis points.
    /// `slot_seed` is derived from VRF(slot_number || epoch_randomness).
    ///
    /// The selection is deterministic: same seed + weights = same result.
    pub fn select_cluster(weights: &[(ClusterId, u64)], slot_seed: &Hash) -> Option<ClusterId> {
        if weights.is_empty() {
            return None;
        }

        let total_weight: u64 = weights.iter().map(|(_, w)| w).sum();
        if total_weight == 0 {
            return None;
        }

        let target = Self::sample(slot_seed, total_weight as u128) as u64;

        let mut cumulative = 0u64;
        for (cluster_id, weight) in weights {
            cumulative += weight;
            if target < cumulative {
                return Some(*cluster_id);
            }
        }

        // Should never reach here, but return last cluster as fallback
        Some(weights.last().unwrap().0)
    }

    /// Select a validator within a cluster based on stake-weighted random selection.
    ///
    /// `validators` must be pre-filtered to only include eligible validators
    /// from the chosen cluster.
    pub fn select_validator(
        validators: &[&ValidatorInfo],
        slot_seed: &Hash,
    ) -> Option<ValidatorId> {
        if validators.is_empty() {
            return None;
        }

        let weights: Vec<u128> = validators.iter().map(|v| v.selection_weight()).collect();
        let total_weight: u128 = weights.iter().sum();

        if total_weight == 0 {
            return None;
        }

        // Independent seed for the second draw, so cluster and validator
        // choice are not correlated.
        let mut e = Encoder::new(domain::VALIDATOR_SEED);
        e.hash(slot_seed);
        let target = Self::sample(&e.digest(), total_weight);

        let mut cumulative = 0u128;
        for (i, weight) in weights.iter().enumerate() {
            cumulative += weight;
            if target < cumulative {
                return Some(validators[i].id);
            }
        }

        Some(validators.last().unwrap().id)
    }

    /// Compute the slot seed from slot number and epoch randomness.
    ///
    /// `epoch_randomness` comes from `RandomnessBeacon`, fixed an epoch ahead,
    /// so nothing a producer puts in a block can move this value.
    pub fn compute_slot_seed(slot_number: u64, epoch_randomness: &Hash) -> Hash {
        let mut e = Encoder::new(domain::SLOT_SEED);
        e.hash(epoch_randomness).u64(slot_number);
        e.digest()
    }

    /// Uniform-ish draw in `[0, upper_bound)`: first 16 bytes of the seed as a
    /// big-endian `u128`, reduced modulo the bound. No RNG involved, so no
    /// risk of a dependency bump changing the value. Modulo bias is
    /// `upper_bound / 2^128`, negligible for any realistic weight total.
    fn sample(seed: &Hash, upper_bound: u128) -> u128 {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&seed.as_bytes()[..16]);
        u128::from_be_bytes(bytes) % upper_bound
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;
    use crate::types::validator::ValidatorStatus;

    fn make_test_validator(cluster: ClusterId, stake: u128) -> ValidatorInfo {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();
        let mut v = ValidatorInfo::new(pk, cluster, stake, 1000);
        v.status = ValidatorStatus::Bonded;
        v
    }

    #[test]
    fn test_select_cluster_deterministic() {
        let weights = vec![
            (ClusterId::AFRICA, 500),
            (ClusterId::EUROPE, 1000),
            (ClusterId::ASIA, 1500),
            (ClusterId::AMERICAS, 500),
        ];
        let seed = Hash::compute(b"slot_42");

        let result1 = SlotScheduler::select_cluster(&weights, &seed);
        let result2 = SlotScheduler::select_cluster(&weights, &seed);
        assert_eq!(result1, result2, "Same seed must produce same result");
    }

    #[test]
    fn test_select_cluster_different_seeds() {
        let weights = vec![
            (ClusterId::AFRICA, 2500),
            (ClusterId::EUROPE, 2500),
            (ClusterId::ASIA, 2500),
            (ClusterId::AMERICAS, 2500),
        ];

        // With equal weights and many different seeds, we should see variety
        let mut selected = std::collections::HashSet::new();
        for i in 0u64..100 {
            let seed = Hash::compute(&i.to_le_bytes());
            if let Some(cluster) = SlotScheduler::select_cluster(&weights, &seed) {
                selected.insert(cluster);
            }
        }

        assert!(
            selected.len() >= 3,
            "With equal weights, most clusters should be selected over 100 trials"
        );
    }

    #[test]
    fn test_select_cluster_weighted() {
        // Give one cluster overwhelming weight
        let weights = vec![(ClusterId::AFRICA, 1), (ClusterId::EUROPE, 99_999)];

        let mut europe_count = 0;
        for i in 0u64..100 {
            let seed = Hash::compute(&i.to_le_bytes());
            if let Some(cluster) = SlotScheduler::select_cluster(&weights, &seed) {
                if cluster == ClusterId::EUROPE {
                    europe_count += 1;
                }
            }
        }

        assert!(
            europe_count >= 90,
            "Heavily weighted cluster should win most slots, got {}",
            europe_count
        );
    }

    #[test]
    fn test_select_validator_deterministic() {
        let v1 = make_test_validator(ClusterId::AFRICA, ValidatorInfo::MIN_STAKE);
        let v2 = make_test_validator(ClusterId::AFRICA, ValidatorInfo::MIN_STAKE * 2);
        let validators = vec![&v1, &v2];
        let seed = Hash::compute(b"slot_42");

        let r1 = SlotScheduler::select_validator(&validators, &seed);
        let r2 = SlotScheduler::select_validator(&validators, &seed);
        assert_eq!(r1, r2);
    }

    #[test]
    fn test_select_validator_weighted_by_stake() {
        let v1 = make_test_validator(ClusterId::AFRICA, ValidatorInfo::MIN_STAKE);
        let v2 = make_test_validator(ClusterId::AFRICA, ValidatorInfo::MIN_STAKE * 100); // 100x stake
        let validators = vec![&v1, &v2];

        let mut v2_count = 0;
        for i in 0u64..100 {
            let seed = Hash::compute(&i.to_le_bytes());
            if let Some(id) = SlotScheduler::select_validator(&validators, &seed) {
                if id == v2.id {
                    v2_count += 1;
                }
            }
        }

        assert!(
            v2_count >= 80,
            "Higher-staked validator should be selected much more often, got {}",
            v2_count
        );
    }

    #[test]
    fn test_slot_seed_deterministic() {
        let epoch_rand = Hash::compute(b"epoch_1");
        let s1 = SlotScheduler::compute_slot_seed(42, &epoch_rand);
        let s2 = SlotScheduler::compute_slot_seed(42, &epoch_rand);
        assert_eq!(s1, s2);

        let s3 = SlotScheduler::compute_slot_seed(43, &epoch_rand);
        assert_ne!(s1, s3, "Different slots produce different seeds");
    }

    /// The PoRA thesis in one test: a cluster with zero activity still wins
    /// about 5% of slots against three busy ones.
    #[test]
    fn test_idle_cluster_wins_floor_share_of_slots() {
        use crate::config::ChainConfig;
        use crate::consensus::ActivityScorer;
        use crate::types::activity::ClusterScore;

        let score = |cluster_id, normalized_score| ClusterScore {
            cluster_id,
            tx_count: 0,
            tx_value: 0,
            unique_signers: 0,
            contract_calls: 0,
            cross_cluster_tx: 0,
            raw_score: 0,
            normalized_score,
        };
        let scorer = ActivityScorer::new(ChainConfig::default(), &[]);
        let weights = scorer.selection_weights(&[
            score(ClusterId::AFRICA, 0),
            score(ClusterId::EUROPE, 10_000),
            score(ClusterId::ASIA, 12_000),
            score(ClusterId::AMERICAS, 30_000),
        ]);

        let trials = 20_000u64;
        let randomness = Hash::compute(b"epoch");
        let africa_wins = (0..trials)
            .filter(|&slot| {
                let seed = SlotScheduler::compute_slot_seed(slot, &randomness);
                SlotScheduler::select_cluster(&weights, &seed) == Some(ClusterId::AFRICA)
            })
            .count() as u64;

        let share_bps = africa_wins * 10_000 / trials;
        assert!(
            (430..=570).contains(&share_bps),
            "idle cluster should win ~5% of slots, got {share_bps} bps"
        );
    }

    #[test]
    fn test_empty_inputs() {
        let seed = Hash::compute(b"test");
        assert!(SlotScheduler::select_cluster(&[], &seed).is_none());
        assert!(SlotScheduler::select_validator(&[], &seed).is_none());
    }
}
