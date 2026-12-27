//! Chain and node configuration for Nexora.

use serde::{Deserialize, Serialize};

/// Chain-wide configuration parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    /// Unique chain identifier (e.g., "nexora-mainnet-1").
    pub chain_id: String,

    /// Protocol version at genesis; later versions follow `upgrades`
    /// (see `crate::protocol`).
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

    /// Region attestation (see `crate::attestation`): the RTT under which an
    /// anchor places a validator in its region.
    #[serde(default = "default_region_max_rtt_ms")]
    pub region_max_rtt_ms: u32,

    /// Verified replies an anchor needs before its RTT counts.
    #[serde(default = "default_attestation_min_samples")]
    pub attestation_min_samples: u32,

    /// Consecutive failed attestation epochs that slash a region claim.
    #[serde(default = "default_attestation_fail_epochs")]
    pub attestation_fail_epochs: u32,

    /// Largest share of a cluster's attested validators one network (ASN)
    /// may hold, in basis points; 10,000 disables the cap.
    #[serde(default = "default_asn_cap_bps")]
    pub asn_cap_bps: u32,

    /// A validator whose precommit is missing from this many commits in a
    /// row is slashed for downtime and jailed.
    #[serde(default = "default_max_consecutive_missed")]
    pub max_consecutive_missed_slots: u64,

    /// Misbehaviour evidence older than this many blocks is no longer
    /// accepted.
    #[serde(default = "default_max_evidence_age")]
    pub max_evidence_age_blocks: u64,

    /// Floor of the base fee per gas (see `crate::economics`).
    #[serde(default = "default_min_base_fee")]
    pub min_base_fee: u64,

    /// The block reward halves every this many blocks; 0 never halves.
    #[serde(default = "default_halving_interval")]
    pub halving_interval_blocks: u64,

    /// Share of each block reward paid to the producer's operator.
    #[serde(default = "default_producer_reward_bps")]
    pub producer_reward_bps: u128,

    /// Share of each block reward split among the producer's cluster peers.
    /// The rest of the reward is burned.
    #[serde(default = "default_cluster_reward_bps")]
    pub cluster_reward_bps: u128,

    /// Part of `producer_reward_bps` paid only in proportion to the voting
    /// power whose precommits the block's `last_commit` includes; the
    /// unpaid part is burned. Leaving a validator's precommit out, which
    /// counts against it as downtime, costs the producer this much.
    #[serde(default = "default_commit_inclusion_bps")]
    pub commit_inclusion_bps: u128,

    /// Least an anchor must have bonded for its reports to count, in base
    /// units, from protocol v3 (see `crate::attestation::AnchorBond`); 0
    /// requires no bond. Anchors must bond before the upgrade that turns
    /// this on, or their clusters give no verdicts until they do.
    #[serde(default)]
    pub anchor_min_bond: u128,

    /// How long validators may vote on an anchor proposal, in ms, from
    /// protocol v4 (see `crate::attestation::AnchorProposal`).
    #[serde(default = "default_anchor_vote_period_ms")]
    pub anchor_vote_period_ms: u64,

    /// Protocol upgrades, by activation height (see `crate::protocol`).
    /// Not hashed anywhere, so it can be extended on a running chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upgrades: Vec<crate::protocol::ProtocolUpgrade>,
}

/// A week.
fn default_anchor_vote_period_ms() -> u64 {
    7 * 24 * 60 * 60 * 1000
}

fn default_min_base_fee() -> u64 {
    1
}

/// Four years of 3-second blocks.
fn default_halving_interval() -> u64 {
    4 * 365 * 24 * 60 * 60 / 3
}

fn default_producer_reward_bps() -> u128 {
    7_000
}

fn default_cluster_reward_bps() -> u128 {
    2_000
}

fn default_commit_inclusion_bps() -> u128 {
    1_000
}

fn default_region_max_rtt_ms() -> u32 {
    45
}

fn default_attestation_min_samples() -> u32 {
    5
}

fn default_attestation_fail_epochs() -> u32 {
    3
}

fn default_asn_cap_bps() -> u32 {
    3_334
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
            version: crate::protocol::CURRENT,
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
            region_max_rtt_ms: default_region_max_rtt_ms(),
            attestation_min_samples: default_attestation_min_samples(),
            attestation_fail_epochs: default_attestation_fail_epochs(),
            asn_cap_bps: default_asn_cap_bps(),
            max_consecutive_missed_slots: default_max_consecutive_missed(),
            max_evidence_age_blocks: default_max_evidence_age(),
            min_base_fee: default_min_base_fee(),
            halving_interval_blocks: default_halving_interval(),
            producer_reward_bps: default_producer_reward_bps(),
            cluster_reward_bps: default_cluster_reward_bps(),
            commit_inclusion_bps: default_commit_inclusion_bps(),
            anchor_min_bond: 0,
            anchor_vote_period_ms: default_anchor_vote_period_ms(),
            upgrades: Vec::new(),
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

    /// The thresholds region claims are judged by.
    pub fn attestation_rules(&self) -> crate::attestation::AttestationRules {
        crate::attestation::AttestationRules {
            max_rtt_us: self.region_max_rtt_ms.saturating_mul(1_000),
            min_samples: self.attestation_min_samples,
            fail_epochs: self.attestation_fail_epochs.max(1),
            asn_cap_bps: self.asn_cap_bps,
        }
    }

    /// The anchor voting period in epochs.
    pub fn anchor_vote_epochs(&self) -> u64 {
        self.epochs_for(self.anchor_vote_period_ms)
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
