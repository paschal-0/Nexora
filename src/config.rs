//! Chain and node configuration for Nexora.

use serde::{Deserialize, Serialize};

/// Chain-wide configuration parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    /// Unique chain identifier (e.g., "nexora-mainnet-1").
    pub chain_id: String,

    /// Protocol version.
    pub version: u32,

    /// Slot duration in milliseconds.
    pub slot_duration_ms: u64,

    /// Number of slots per epoch.
    pub slots_per_epoch: u64,

    /// BFT finality timeout in milliseconds.
    pub finality_timeout_ms: u64,

    /// Minimum validator stake (in base NXR units).
    pub min_validator_stake: u128,

    /// Unbonding period in milliseconds.
    pub unbonding_period_ms: u64,

    /// Maximum number of regional clusters.
    pub max_clusters: u8,

    /// Minimum validators per active cluster.
    pub min_validators_per_cluster: u32,

    /// Minimum floor for cluster selection probability (basis points, 500 = 5%).
    pub cluster_min_floor_bps: u64,

    /// Block reward in base NXR units.
    pub block_reward: u128,

    /// Maximum transactions per block.
    pub max_txs_per_block: usize,

    /// Maximum block size in bytes.
    pub max_block_size_bytes: usize,

    /// Minimum balance (base NXR units) an address must hold at the end of an
    /// epoch to count toward its cluster's `UniqueSigners`. Every counted
    /// Sybil address has to lock this much at the same time.
    pub min_signer_balance: u128,

    /// A validator that misses this many of its leader slots in a row is
    /// slashed for downtime and jailed.
    #[serde(default = "default_max_consecutive_missed")]
    pub max_consecutive_missed_slots: u64,

    /// Misbehaviour evidence older than this many blocks is no longer
    /// accepted.
    #[serde(default = "default_max_evidence_age")]
    pub max_evidence_age_blocks: u64,
}

fn default_max_consecutive_missed() -> u64 {
    50
}

fn default_max_evidence_age() -> u64 {
    10_000
}

impl Default for ChainConfig {
    fn default() -> Self {
        ChainConfig {
            chain_id: "nexora-testnet-1".to_string(),
            version: 1,
            // 3s, not 2s: a Tendermint-style commit needs three sequential
            // message delays, and worst-case inter-region RTT is ~300ms.
            // Retune from measured devnet latency (ROADMAP §5).
            slot_duration_ms: 3_000,
            slots_per_epoch: 100,                   // 300 seconds per epoch
            finality_timeout_ms: 9_000,             // 3 slots
            min_validator_stake: 1_000_000_000_000, // 1,000 NXR
            unbonding_period_ms: 21 * 24 * 60 * 60 * 1000, // 21 days
            max_clusters: 8,
            min_validators_per_cluster: 4,
            cluster_min_floor_bps: 500,   // 5%
            block_reward: 10_000_000_000, // 10 NXR
            max_txs_per_block: 1_000,
            max_block_size_bytes: 2 * 1024 * 1024, // 2 MB
            min_signer_balance: 10_000_000_000,    // 10 NXR
            max_consecutive_missed_slots: default_max_consecutive_missed(),
            max_evidence_age_blocks: default_max_evidence_age(),
        }
    }
}

impl ChainConfig {
    /// Create a development/test configuration with faster timing.
    pub fn dev() -> Self {
        ChainConfig {
            chain_id: "nexora-dev".to_string(),
            slot_duration_ms: 500, // 0.5 seconds for fast testing
            slots_per_epoch: 10,
            finality_timeout_ms: 2_000,
            min_validator_stake: 100_000_000, // 0.1 NXR (low for testing)
            unbonding_period_ms: 60_000,      // 1 minute
            min_validators_per_cluster: 1,    // allow single-node clusters
            max_consecutive_missed_slots: 10,
            ..Default::default()
        }
    }

    /// Epoch duration in milliseconds.
    pub fn epoch_duration_ms(&self) -> u64 {
        self.slot_duration_ms * self.slots_per_epoch
    }

    /// Whole epochs covering `duration_ms` (at least one).
    pub fn epochs_for(&self, duration_ms: u64) -> u64 {
        duration_ms.div_ceil(self.epoch_duration_ms().max(1)).max(1)
    }

    /// The unbonding period in epochs.
    pub fn unbonding_epochs(&self) -> u64 {
        self.epochs_for(self.unbonding_period_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ChainConfig::default();
        assert_eq!(config.slot_duration_ms, 3_000);
        assert_eq!(config.slots_per_epoch, 100);
        assert_eq!(config.epoch_duration_ms(), 300_000); // 300 seconds
    }

    #[test]
    fn test_dev_config() {
        let config = ChainConfig::dev();
        assert_eq!(config.slot_duration_ms, 500);
        assert_eq!(config.min_validators_per_cluster, 1);
    }
}
